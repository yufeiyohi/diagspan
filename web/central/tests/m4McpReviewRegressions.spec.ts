import { describe, expect, it, vi } from 'vitest';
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
  managedCount: 0,
  onlineCount: 0,
  pending: [],
  sessions: []
};

function makeToken(overrides: Partial<McpTokenDto> = {}): McpTokenDto {
  return {
    id: 'tok-rev-1',
    name: 'CLI Client',
    userId: 'u-opaque-1',
    username: 'robin.eng',
    provider: 'ldap',
    scopes: ['read'],
    createdAtUtc: '2026-12-27T20:00:00Z',
    expiresAtUtc: '2027-01-26T20:00:00Z',
    lastUsedAtUtc: null,
    revokedAtUtc: null,
    ...overrides
  };
}

describe('M4.3 review regressions: stale one-time secret and stale GET vs newer mutations', () => {
  it('does not reveal one-time secret when createMcpToken completes after navigating away and back', async () => {
    const slowCreate = deferred<Response>();
    const createdToken = makeToken({ id: 'tok-nav-1', name: 'Nav Token' });

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'robin.eng',
          role: 'engineer',
          layout: 'table',
          csrfToken: 'csrf-nav-sec'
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
          tokens: [createdToken]
        } satisfies McpPersonalTokensResponse);
      }
      if (method === 'POST' && url === '/api/mcp/tokens') {
        return slowCreate.promise;
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const store = createCentralStore(createApiClient(fetchMock));
    await store.restoreSession();
    await store.selectSection('mcp');

    // Start creating token (hangs), navigate away to workspace, then navigate back to mcp!
    const createPromise = store.createMcpToken({
      name: 'Nav Token',
      expiresInDays: 30,
      scopes: ['read']
    });
    await store.selectSection('workspace');
    await store.selectSection('mcp');

    // Now the stale create completes while activeSection is 'mcp' again -> MUST NOT reveal secret!
    slowCreate.resolve(
      jsonResponse({ token: createdToken, secret: 'ds_mcp_STALE_NAV_SECRET' }, 201)
    );
    await createPromise;

    expect(store.mcpCreatedSecret.value).toBeNull();
  });

  it('does not reveal secret if subsequent GET /api/mcp/tokens returns 403 after create', async () => {
    let getCalls = 0;
    const createdToken = makeToken({ id: 'tok-403-1', name: 'Lost Scope Token' });

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'robin.eng',
          role: 'engineer',
          layout: 'table',
          csrfToken: 'csrf-403-sec'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url === '/api/mcp/tokens') {
        getCalls += 1;
        if (getCalls === 1) {
          return jsonResponse({
            enabled: true,
            userEnabled: true,
            allowHistory: false,
            tokens: []
          } satisfies McpPersonalTokensResponse);
        }
        return emptyResponse(403);
      }
      if (method === 'POST' && url === '/api/mcp/tokens') {
        return jsonResponse({ token: createdToken, secret: 'fake403' }, 201);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const store = createCentralStore(createApiClient(fetchMock));
    await store.restoreSession();
    await store.selectSection('mcp');

    await store.createMcpToken({ name: 'Lost Scope Token', expiresInDays: 30, scopes: ['read'] });

    expect(store.mcpCreatedSecret.value).toBeNull();
    expect(store.mcpPersonal.value).toBeNull();
    expect(store.mcpPersonalErrorKey.value).toBe('mcpErrorForbidden');
  });

  it('clears displayed one-time secret on refresh when admin revoked that token elsewhere, while preserving secret on ordinary create', async () => {
    let getCalls = 0;
    const newToken = makeToken({ id: 'tok-elsewhere-1', name: 'Elsewhere Token' });

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'robin.eng',
          role: 'engineer',
          layout: 'table',
          csrfToken: 'csrf-elsewhere'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url === '/api/mcp/tokens') {
        getCalls += 1;
        if (getCalls === 1) {
          return jsonResponse({
            enabled: true,
            userEnabled: true,
            allowHistory: false,
            tokens: []
          } satisfies McpPersonalTokensResponse);
        }
        if (getCalls === 2) {
          // Fresh list right after create: token is active!
          return jsonResponse({
            enabled: true,
            userEnabled: true,
            allowHistory: false,
            tokens: [newToken]
          } satisfies McpPersonalTokensResponse);
        }
        // Subsequent refresh: admin revoked it elsewhere!
        return jsonResponse({
          enabled: true,
          userEnabled: true,
          allowHistory: false,
          tokens: [{ ...newToken, revokedAtUtc: '2026-12-27T22:50:00Z' }]
        } satisfies McpPersonalTokensResponse);
      }
      if (method === 'POST' && url === '/api/mcp/tokens') {
        return jsonResponse({ token: newToken, secret: 'ds_mcp_ACTIVE_ONCE' }, 201);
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

    // Ordinary create succeeds and displays secret alongside fresh active list
    await wrapper.find('[data-testid="mcp-create-token-btn"]').trigger('click');
    await flushPromises();
    const nameInput = document.body.querySelector<HTMLInputElement>('[data-testid="mcp-token-name-input"]');
    nameInput!.value = 'Elsewhere Token';
    nameInput!.dispatchEvent(new Event('input'));
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="mcp-create-submit-btn"]')!.click();
    await flushPromises();

    expect(wrapper.find('[data-testid="mcp-created-secret-input"]').exists()).toBe(true);

    // Refresh sees admin revoked the token elsewhere -> clears displayed one-time secret!
    await wrapper.find('[data-testid="mcp-refresh-btn"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="mcp-created-secret-input"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="mcp-token-status-tok-elsewhere-1"]').text()).toContain(
      'Revoked'
    );

    wrapper.unmount();
  });

  it('prevents stale in-flight personal and admin GETs from overwriting newer mutations', async () => {
    const slowPersonalGet = deferred<Response>();
    const slowAdminGet = deferred<Response>();
    let personalGets = 0;
    let adminGets = 0;

    const activeToken = makeToken({ id: 'tok-race-1' });
    const revokedToken = makeToken({ id: 'tok-race-1', revokedAtUtc: '2026-12-27T22:55:00Z' });

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-race'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url === '/api/mcp/tokens') {
        personalGets += 1;
        if (personalGets === 1) {
          return jsonResponse({
            enabled: true,
            userEnabled: true,
            allowHistory: false,
            tokens: [activeToken]
          } satisfies McpPersonalTokensResponse);
        }
        if (personalGets === 2) {
          return slowPersonalGet.promise;
        }
        return jsonResponse({
          enabled: true,
          userEnabled: true,
          allowHistory: false,
          tokens: [revokedToken]
        } satisfies McpPersonalTokensResponse);
      }
      if (method === 'POST' && url === '/api/mcp/tokens/tok-race-1/revoke') {
        return emptyResponse(204);
      }
      if (method === 'GET' && url === '/api/admin/mcp') {
        adminGets += 1;
        if (adminGets === 1) {
          return jsonResponse({
            enabled: false,
            requestsPerMinute: 60,
            users: [],
            tokens: [activeToken],
            calls: []
          } satisfies McpAdminOverviewResponse);
        }
        if (adminGets === 2) {
          return slowAdminGet.promise;
        }
        return jsonResponse({
          enabled: true,
          requestsPerMinute: 240,
          users: [],
          tokens: [revokedToken],
          calls: []
        } satisfies McpAdminOverviewResponse);
      }
      if (method === 'PUT' && url === '/api/admin/mcp/settings') {
        return emptyResponse(204);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const store = createCentralStore(createApiClient(fetchMock));
    await store.restoreSession();
    await store.selectSection('mcp');

    // Start slow GET #2, then run revoke mutation (which triggers fresh GET #3)
    const pSlowPersonal = store.refreshMcpTokens();
    const revokeRes = await store.revokeMcpToken('tok-race-1');
    expect(revokeRes.ok).toBe(true);
    expect(store.mcpPersonal.value?.tokens[0].revokedAtUtc).toBe('2026-12-27T22:55:00Z');

    // Now stale GET #2 resolves with activeToken -> MUST NOT overwrite revokedToken!
    slowPersonalGet.resolve(
      jsonResponse({
        enabled: true,
        userEnabled: true,
        allowHistory: false,
        tokens: [activeToken]
      } satisfies McpPersonalTokensResponse)
    );
    expect(await pSlowPersonal).toBe(false);
    expect(store.mcpPersonal.value?.tokens[0].revokedAtUtc).toBe('2026-12-27T22:55:00Z');

    // Same for Admin MCP: start slow GET #2, then save settings (triggers fresh GET #3)
    await store.selectSection('admin-mcp');
    const pSlowAdmin = store.refreshAdminMcp();
    const settingsRes = await store.updateAdminMcpSettings({
      enabled: true,
      requestsPerMinute: 240
    });
    expect(settingsRes.ok).toBe(true);
    expect(store.mcpAdmin.value?.enabled).toBe(true);
    expect(store.mcpAdmin.value?.requestsPerMinute).toBe(240);

    // Late stale Admin GET #2 resolves with enabled:false, rpm:60 -> MUST NOT overwrite!
    slowAdminGet.resolve(
      jsonResponse({
        enabled: false,
        requestsPerMinute: 60,
        users: [],
        tokens: [activeToken],
        calls: []
      } satisfies McpAdminOverviewResponse)
    );
    expect(await pSlowAdmin).toBe(false);
    expect(store.mcpAdmin.value?.enabled).toBe(true);
    expect(store.mcpAdmin.value?.requestsPerMinute).toBe(240);
  });

  it('supports toggling light and dark modes on both personal and admin MCP views', async () => {
    document.documentElement.classList.remove('dark');
    window.localStorage.removeItem('diagspan.central.theme');

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-theme-mcp'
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
          tokens: [makeToken({ id: 'tok-theme-1' })]
        } satisfies McpPersonalTokensResponse);
      }
      if (method === 'GET' && url === '/api/admin/mcp') {
        return jsonResponse({
          enabled: true,
          requestsPerMinute: 60,
          users: [
            {
              userId: 'u-theme-1',
              username: 'robin.eng',
              provider: 'ldap',
              enabled: true,
              allowHistory: false
            }
          ],
          tokens: [makeToken({ id: 'tok-theme-1' })],
          calls: []
        } satisfies McpAdminOverviewResponse);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    // Personal MCP in light mode -> toggle to dark mode
    await wrapper.find('[data-testid="nav-section-mcp"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="mcp-tokens-view"]').exists()).toBe(true);
    expect(document.documentElement.classList.contains('dark')).toBe(false);

    await wrapper.find('[data-testid="toggle-theme-btn"]').trigger('click');
    await flushPromises();
    expect(document.documentElement.classList.contains('dark')).toBe(true);
    expect(wrapper.find('[data-testid="mcp-config-example"]').exists()).toBe(true);

    // Admin MCP in dark mode -> toggle back to light mode
    await wrapper.find('[data-testid="nav-section-admin-mcp"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="admin-mcp-view"]').exists()).toBe(true);
    expect(document.documentElement.classList.contains('dark')).toBe(true);

    await wrapper.find('[data-testid="toggle-theme-btn"]').trigger('click');
    await flushPromises();
    expect(document.documentElement.classList.contains('dark')).toBe(false);

    wrapper.unmount();
  });

  it('reverts admin user enabled and history checkboxes to server values and shows error when PUT fails', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-revert-500'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url === '/api/admin/mcp') {
        return jsonResponse({
          enabled: true,
          requestsPerMinute: 60,
          users: [
            {
              userId: 'usr-revert-1',
              username: 'robin.eng',
              provider: 'ldap',
              enabled: true,
              allowHistory: false
            }
          ],
          tokens: [],
          calls: []
        } satisfies McpAdminOverviewResponse);
      }
      if (method === 'PUT' && url === '/api/admin/mcp/users/usr-revert-1') {
        return emptyResponse(500);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    await wrapper.find('[data-testid="nav-section-admin-mcp"]').trigger('click');
    await flushPromises();

    const enabledCheckbox = wrapper.find<HTMLInputElement>(
      '[data-testid="admin-mcp-user-enabled-usr-revert-1"]'
    );
    const historyCheckbox = wrapper.find<HTMLInputElement>(
      '[data-testid="admin-mcp-user-history-usr-revert-1"]'
    );

    expect(enabledCheckbox.element.checked).toBe(true);
    expect(historyCheckbox.element.checked).toBe(false);

    // Attempt to disable user -> PUT 500 -> checkbox must revert to true and error must be shown
    await enabledCheckbox.setValue(false);
    await flushPromises();

    expect(enabledCheckbox.element.checked).toBe(true);
    expect(wrapper.find('[data-testid="action-error"]').exists()).toBe(true);

    // Attempt to enable history -> PUT 500 -> checkbox must revert to false and error must be shown
    await historyCheckbox.setValue(true);
    await flushPromises();

    expect(historyCheckbox.element.checked).toBe(false);
    expect(wrapper.find('[data-testid="action-error"]').exists()).toBe(true);

    wrapper.unmount();
  });
});
