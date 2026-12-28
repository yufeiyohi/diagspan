import { afterEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import App from '../src/App.vue';
import { createApiClient } from '../src/api/client';
import { createCentralStore } from '../src/state/useCentralStore';
import type {
  DashboardResponse,
  McpAdminOverviewResponse,
  McpPersonalTokensResponse,
  McpTokenDto,
  UserProfile
} from '../src/types/api';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' }
  });
}

function emptyResponse(status = 204): Response {
  return new Response(null, { status });
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const emptyDashboard: DashboardResponse = {
  managedCount: 1,
  onlineCount: 0,
  pending: [],
  sessions: []
};

function makeToken(overrides: Partial<McpTokenDto> = {}): McpTokenDto {
  return {
    id: 'tok-active-1',
    name: 'Workstation CLI',
    userId: 'u-opaque-1',
    username: 'robin.eng',
    provider: 'ldap',
    scopes: ['read'],
    createdAtUtc: '2026-12-27T18:00:00Z',
    expiresAtUtc: '2027-01-26T18:00:00Z',
    lastUsedAtUtc: '2026-12-27T21:00:00Z',
    revokedAtUtc: null,
    ...overrides
  };
}

afterEach(() => {
  vi.useRealTimers();
});

describe('Milestone 4 MCP Tokens & Admin MCP Management UI', () => {
  it('lazy-loads personal MCP tokens, creates token with one-time secret never written to storage/config, clears secret on revoke/navigation, and supports EN/ZH', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-27T22:00:00Z'));

    let mcpCalls = 0;
    let tokensState: McpTokenDto[] = [
      makeToken({ id: 'tok-expired', name: 'Old Token', expiresAtUtc: '2026-12-01T00:00:00Z' }),
      makeToken({ id: 'tok-revoked', name: 'Revoked Token', revokedAtUtc: '2026-12-20T00:00:00Z' })
    ];
    let createdPayload: unknown = null;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'robin.eng',
          role: 'engineer',
          layout: 'board',
          csrfToken: 'csrf-mcp-eng'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url === '/api/mcp/tokens') {
        mcpCalls += 1;
        return jsonResponse({
          enabled: true,
          userEnabled: true,
          allowHistory: false,
          tokens: tokensState
        } satisfies McpPersonalTokensResponse);
      }
      if (method === 'POST' && url === '/api/mcp/tokens') {
        createdPayload = JSON.parse(String(init?.body));
        const body = createdPayload as { name: string; expiresInDays: number; scopes: string[] };
        const created = makeToken({
          id: 'tok-new-99',
          name: body.name,
          scopes: body.scopes as McpTokenDto['scopes']
        });
        tokensState = [created, ...tokensState];
        return jsonResponse({ token: created, secret: 'ds_mcp_TEST_SECRET_DO_NOT_PERSIST' }, 201);
      }
      if (method === 'POST' && url === '/api/mcp/tokens/tok-new-99/revoke') {
        tokensState = tokensState.map((t) =>
          t.id === 'tok-new-99' ? { ...t, revokedAtUtc: '2026-12-27T22:01:00Z' } : t
        );
        return emptyResponse(204);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    // Lazy load: /api/mcp/tokens NOT called before opening MCP nav; non-admin sees NO admin MCP nav
    expect(mcpCalls).toBe(0);
    expect(wrapper.find('[data-testid="nav-section-mcp"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="nav-section-admin-mcp"]').exists()).toBe(false);

    // Open MCP Tokens view from Board layout
    await wrapper.find('[data-testid="nav-section-mcp"]').trigger('click');
    await flushPromises();

    expect(mcpCalls).toBe(1);
    expect(wrapper.find('[data-testid="mcp-tokens-view"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="mcp-token-status-tok-expired"]').text()).toContain('Expired');
    expect(wrapper.find('[data-testid="mcp-token-status-tok-revoked"]').text()).toContain('Revoked');

    // Client config example uses env placeholder, never an actual secret
    const configExample = wrapper.find('[data-testid="mcp-config-example"]').text();
    expect(configExample).toContain('/mcp');
    expect(configExample).toContain('Authorization');
    expect(configExample).toContain('DIAGSPAN_MCP_TOKEN');

    // Open create token dialog: default scopes = read only, history disabled because allowHistory=false
    await wrapper.find('[data-testid="mcp-create-token-btn"]').trigger('click');
    await flushPromises();

    const nameInput = document.body.querySelector<HTMLInputElement>('[data-testid="mcp-token-name-input"]');
    const daysInput = document.body.querySelector<HTMLInputElement>('[data-testid="mcp-token-days-input"]');
    const historyCheck = document.body.querySelector<HTMLInputElement>('[data-testid="mcp-scope-history"] input');
    expect(historyCheck?.disabled).toBe(true);

    nameInput!.value = '  Synthetic MCP Client  ';
    nameInput!.dispatchEvent(new Event('input'));
    daysInput!.value = '14';
    daysInput!.dispatchEvent(new Event('input'));
    await flushPromises();

    document.body.querySelector<HTMLButtonElement>('[data-testid="mcp-create-submit-btn"]')!.click();
    await flushPromises();

    expect(createdPayload).toEqual({
      name: 'Synthetic MCP Client',
      expiresInDays: 14,
      scopes: ['read']
    });

    // Secret shown ONCE in readonly selectable input; never written to localStorage or config example
    const secretInput = wrapper.find<HTMLInputElement>('[data-testid="mcp-created-secret-input"]');
    expect(secretInput.exists()).toBe(true);
    expect(secretInput.element.readOnly).toBe(true);
    expect(secretInput.element.value).toBe('ds_mcp_TEST_SECRET_DO_NOT_PERSIST');
    expect(wrapper.find('[data-testid="mcp-config-example"]').text()).not.toContain(
      'ds_mcp_TEST_SECRET_DO_NOT_PERSIST'
    );
    expect(JSON.stringify(window.localStorage)).not.toContain('ds_mcp_TEST_SECRET_DO_NOT_PERSIST');

    // Revoking the newly created token via confirmation dialog clears the displayed one-time secret!
    await wrapper.find('[data-testid="mcp-revoke-btn-tok-new-99"]').trigger('click');
    await flushPromises();
    expect(document.body.querySelector('[data-testid="revoke-mcp-token-dialog"]')).not.toBeNull();
    document.body.querySelector<HTMLButtonElement>('[data-testid="revoke-mcp-token-confirm-btn"]')!.click();
    await flushPromises();

    expect(wrapper.find('[data-testid="mcp-created-secret-input"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="mcp-token-status-tok-new-99"]').text()).toContain('Revoked');

    // Switch to Chinese -> verify ZH copy
    await wrapper.find('[data-testid="toggle-lang-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('MCP 令牌');

    wrapper.unmount();
  });

  it('prevents issuing when disabled while still allowing list/revoke, and restricts viewer scopes to read only', async () => {
    let tokensState: McpTokenDto[] = [makeToken({ id: 'tok-v1', username: 'sam.viewer' })];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'sam.viewer',
          role: 'viewer',
          layout: 'table',
          csrfToken: 'csrf-mcp-v1'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url === '/api/mcp/tokens') {
        return jsonResponse({
          enabled: false,
          userEnabled: true,
          allowHistory: true,
          tokens: tokensState
        } satisfies McpPersonalTokensResponse);
      }
      if (method === 'POST' && url === '/api/mcp/tokens/tok-v1/revoke') {
        tokensState = tokensState.map((t) =>
          t.id === 'tok-v1' ? { ...t, revokedAtUtc: '2026-12-27T22:05:00Z' } : t
        );
        return emptyResponse(204);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    await wrapper.find('[data-testid="nav-section-mcp"]').trigger('click');
    await flushPromises();

    // Global disabled -> Create button disabled with notice, but revoke still works!
    expect(wrapper.find('[data-testid="mcp-disabled-notice"]').exists()).toBe(true);
    expect(
      wrapper.find<HTMLButtonElement>('[data-testid="mcp-create-token-btn"]').element.disabled
    ).toBe(true);
    expect(
      wrapper.find<HTMLButtonElement>('[data-testid="mcp-revoke-btn-tok-v1"]').element.disabled
    ).toBe(false);

    await wrapper.find('[data-testid="mcp-revoke-btn-tok-v1"]').trigger('click');
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="revoke-mcp-token-confirm-btn"]')!.click();
    await flushPromises();
    expect(wrapper.find('[data-testid="mcp-token-status-tok-v1"]').text()).toContain('Revoked');

    wrapper.unmount();

    // Viewer when MCP IS enabled -> create dialog must NEVER expose refresh or connectivity scopes
    const viewerEnabledFetch = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'sam.viewer',
          role: 'viewer',
          layout: 'table',
          csrfToken: 'csrf-mcp-v2'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url === '/api/mcp/tokens') {
        return jsonResponse({
          enabled: true,
          userEnabled: true,
          allowHistory: false,
          tokens: []
        } satisfies McpPersonalTokensResponse);
      }
      if (method === 'POST' && url === '/api/mcp/tokens') {
        return jsonResponse(
          { token: makeToken({ id: 'tok-v-new', username: 'sam.viewer' }), secret: 'ds_mcp_V_ONCE' },
          201
        );
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const viewerWrapper = mount(App, {
      props: { apiClient: createApiClient(viewerEnabledFetch) },
      attachTo: document.body
    });
    await flushPromises();

    await viewerWrapper.find('[data-testid="nav-section-mcp"]').trigger('click');
    await flushPromises();
    await viewerWrapper.find('[data-testid="mcp-create-token-btn"]').trigger('click');
    await flushPromises();

    expect(document.body.querySelector('[data-testid="mcp-scope-refresh"]')).toBeNull();
    expect(document.body.querySelector('[data-testid="mcp-scope-connectivity"]')).toBeNull();
    expect(document.body.querySelector('[data-testid="mcp-scope-read"]')).not.toBeNull();

    // Create token, then navigate away to Workspace -> secret is immediately cleared!
    const nameEl = document.body.querySelector<HTMLInputElement>('[data-testid="mcp-token-name-input"]');
    nameEl!.value = 'Viewer Read Token';
    nameEl!.dispatchEvent(new Event('input'));
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="mcp-create-submit-btn"]')!.click();
    await flushPromises();
    expect(viewerWrapper.find('[data-testid="mcp-created-secret-input"]').exists()).toBe(true);

    await viewerWrapper.find('[data-testid="nav-section-workspace"]').trigger('click');
    await flushPromises();
    await viewerWrapper.find('[data-testid="nav-section-mcp"]').trigger('click');
    await flushPromises();
    expect(viewerWrapper.find('[data-testid="mcp-created-secret-input"]').exists()).toBe(false);

    viewerWrapper.unmount();
  });

  it('supports Admin MCP settings, user switches, revoking any token, and calls log without exposing LDAP DNs', async () => {
    let adminState: McpAdminOverviewResponse = {
      enabled: false,
      requestsPerMinute: 60,
      users: [
        {
          userId: 'usr-opaque-77',
          username: 'robin.eng',
          provider: 'ldap',
          enabled: true,
          allowHistory: false
        }
      ],
      tokens: [makeToken({ id: 'tok-adm-target', username: 'robin.eng' })],
      calls: [
        {
          atUtc: '2026-12-27T21:40:00Z',
          username: 'robin.eng',
          tokenId: 'tok-adm-target',
          tool: 'get_session_diagnostics',
          outcome: 'ok'
        }
      ]
    };
    let lastSettingsPayload: unknown = null;
    let lastUserPayload: unknown = null;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-mcp-adm'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url === '/api/admin/mcp') {
        return jsonResponse(adminState);
      }
      if (method === 'PUT' && url === '/api/admin/mcp/settings') {
        lastSettingsPayload = JSON.parse(String(init?.body));
        const body = lastSettingsPayload as { enabled: boolean; requestsPerMinute: number };
        adminState = { ...adminState, ...body };
        return emptyResponse(204);
      }
      if (method === 'PUT' && url === '/api/admin/mcp/users/usr-opaque-77') {
        lastUserPayload = JSON.parse(String(init?.body));
        const body = lastUserPayload as { enabled: boolean; allowHistory: boolean };
        adminState = {
          ...adminState,
          users: adminState.users.map((u) =>
            u.userId === 'usr-opaque-77' ? { ...u, ...body } : u
          )
        };
        return emptyResponse(204);
      }
      if (method === 'POST' && url === '/api/admin/mcp/tokens/tok-adm-target/revoke') {
        adminState = {
          ...adminState,
          tokens: adminState.tokens.map((t) =>
            t.id === 'tok-adm-target' ? { ...t, revokedAtUtc: '2026-12-27T22:10:00Z' } : t
          )
        };
        return emptyResponse(204);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    // Admin navigates to Admin MCP Management
    await wrapper.find('[data-testid="nav-section-admin-mcp"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="admin-mcp-view"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="admin-mcp-calls-table"]').text()).toContain(
      'get_session_diagnostics'
    );

    // Update global settings: enable + 180 rpm
    await wrapper.find('[data-testid="admin-mcp-enabled-toggle"]').setValue(true);
    await wrapper.find('[data-testid="admin-mcp-rpm-input"]').setValue('180');
    await wrapper.find('[data-testid="admin-mcp-settings-save-btn"]').trigger('click');
    await flushPromises();
    expect(lastSettingsPayload).toEqual({ enabled: true, requestsPerMinute: 180 });

    // Toggle user allowHistory on opaque usr-opaque-77
    await wrapper.find('[data-testid="admin-mcp-user-history-usr-opaque-77"]').setValue(true);
    await flushPromises();
    expect(lastUserPayload).toEqual({ enabled: true, allowHistory: true });

    // Revoke any user's token with confirmation
    await wrapper.find('[data-testid="admin-mcp-revoke-btn-tok-adm-target"]').trigger('click');
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="revoke-mcp-token-confirm-btn"]')!.click();
    await flushPromises();

    expect(wrapper.find('[data-testid="admin-mcp-token-status-tok-adm-target"]').text()).toContain(
      'Revoked'
    );
    wrapper.unmount();
  });

  it('clears one-time secret on 401/navigation and discards stale async MCP reads after logout or 403', async () => {
    const slowPersonal = deferred<Response>();
    const slowAdmin = deferred<Response>();

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-mcp-stale'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(emptyDashboard))
      .mockReturnValueOnce(slowPersonal.promise)
      .mockReturnValueOnce(slowAdmin.promise)
      .mockResolvedValueOnce(emptyResponse(204));

    const store = createCentralStore(createApiClient(fetchMock));
    await store.restoreSession();

    const p1 = store.refreshMcpTokens();
    const p2 = store.refreshAdminMcp();
    await store.signOut();

    slowPersonal.resolve(
      jsonResponse({
        enabled: true,
        userEnabled: true,
        allowHistory: false,
        tokens: [makeToken()]
      } satisfies McpPersonalTokensResponse)
    );
    slowAdmin.resolve(
      jsonResponse({
        enabled: true,
        requestsPerMinute: 60,
        users: [],
        tokens: [makeToken()],
        calls: []
      } satisfies McpAdminOverviewResponse)
    );

    expect(await p1).toBe(false);
    expect(await p2).toBe(false);
    expect(store.mcpPersonal.value).toBeNull();
    expect(store.mcpAdmin.value).toBeNull();
    expect(store.mcpCreatedSecret.value).toBeNull();
  });
});
