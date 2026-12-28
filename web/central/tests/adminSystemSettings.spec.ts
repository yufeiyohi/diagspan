import { describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import App from '../src/App.vue';
import { createApiClient } from '../src/api/client';
import { createCentralStore } from '../src/state/useCentralStore';
import themeCss from '../src/styles/theme.css?raw';
import type {
  AdminSystemSettingsResponse,
  DashboardResponse,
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
  managedCount: 2,
  onlineCount: 1,
  pending: [],
  sessions: []
};

function makeSystemSettings(
  overrides: Partial<AdminSystemSettingsResponse> = {}
): AdminSystemSettingsResponse {
  return {
    revision: 4,
    canEditLdap: true,
    deviceRunning: true,
    deviceRestartRequired: false,
    runtime: {
      sessionTimeoutMinutes: 60,
      loginPermitLimit: 10,
      loginWindowSeconds: 60,
      actionTimeoutSeconds: 15,
      actionCooldownMs: 1000
    },
    device: {
      enabled: true,
      approvalTimeoutSeconds: 60,
      sessionLifetimeMinutes: 480,
      disconnectGraceSeconds: 30
    },
    ldap: {
      enabled: false,
      serverUrl: 'ldaps://dc1.example.test:636',
      searchBaseDn: 'DC=example,DC=test',
      bindDn: 'CN=svc-diagspan,OU=ServiceAccounts,DC=example,DC=test',
      userPrincipalDomain: 'example.test',
      userFilterAttribute: 'sAMAccountName',
      timeoutSeconds: 10,
      adminGroups: ['CN=DiagSpan-Admins,OU=Groups,DC=example,DC=test'],
      leadGroups: [],
      engineerGroups: ['CN=Support-L2,OU=Groups,DC=example,DC=test'],
      viewerGroups: [],
      hasBindPassword: true
    },
    ...overrides
  };
}

describe('Board Layout B topnav CSS responsiveness and 9-item admin navigation', () => {
  it('enforces nonshrinking nowrap nav buttons, medium-width second row with flexible header height, narrow overflow-x:auto, and 731-900px tools compensation while preserving Layout A', () => {
    const css = themeCss;

    // Base .topnav button must be nonshrinking and nowrap (not only under <=1100px)
    const baseTopnavBtnMatch = css.match(/\.topnav\s+button\s*\{[^}]*\}/);
    expect(baseTopnavBtnMatch).not.toBeNull();
    expect(baseTopnavBtnMatch![0]).toMatch(/white-space:\s*nowrap/);
    expect(baseTopnavBtnMatch![0]).toMatch(/(?:flex-shrink:\s*0|flex:\s*0\s+0\s+auto)/);

    // Medium-width breakpoint (>=1600px, covering 1251px and 9-item EN/ZH) puts B nav in full-width second row with flexible header height
    const mediumMediaBlocks = [...css.matchAll(/@media\s*\(max-width:\s*(\d+)px\)\s*\{([\s\S]*?)\n\}/g)];
    const mediumBlock = mediumMediaBlocks.find((m) => Number(m[1]) >= 1600);
    expect(mediumBlock).toBeDefined();
    expect(mediumBlock![2]).toMatch(/\.top-dark\s*\{[^}]*flex-wrap:\s*wrap/s);
    expect(mediumBlock![2]).toMatch(/\.top-dark\s*\{[^}]*height:\s*auto/s);
    expect(mediumBlock![2]).toMatch(/\.top-dark\s+\.topnav\s*\{[^}]*order:\s*3/s);
    expect(mediumBlock![2]).toMatch(
      /\.top-dark\s+\.topnav\s*\{[^}]*(?:flex-basis:\s*100%|flex:\s*[^;]*100%)/s
    );
    // Medium widths should NOT force overflow-x:auto on .topnav (reserved for narrow widths)
    expect(mediumBlock![2]).not.toMatch(/\.top-dark\s+\.topnav\s*\{[^}]*overflow-x:\s*auto/s);

    // Narrow breakpoint (<=1100px) uses overflow-x:auto inside .top-dark .topnav
    const narrowBlock = mediumMediaBlocks.find((m) => Number(m[1]) === 1100);
    expect(narrowBlock).toBeDefined();
    expect(narrowBlock![2]).toMatch(/\.top-dark\s+\.topnav\s*\{[^}]*overflow-x:\s*auto/s);

    // 731-900px tools compensation scoped to .top-dark (Layout A .top preserved)
    const toolsCompBlock = mediumMediaBlocks.find(
      (m) => Number(m[1]) >= 850 && Number(m[1]) <= 960
    );
    expect(toolsCompBlock).toBeDefined();
    expect(toolsCompBlock![2]).toMatch(/\.top-dark\s+\.tools/);
    expect(toolsCompBlock![2]).not.toMatch(/(?<!-dark)\.top\s+\.tools/);
  });

  it('renders all 9 admin nav items in Board layout after A->B switch in EN/ZH and dark/light modes and guards non-admins in both layouts', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.local',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-nav-9'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'PUT' && url === '/api/me/layout') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { layout: 'table' | 'board' };
        return jsonResponse({ layout: body.layout });
      }
      if (method === 'GET' && url === '/api/admin/system-settings') {
        return jsonResponse(makeSystemSettings());
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    // Layout A shows admin settings nav, and does NOT eager-load settings on login
    expect(wrapper.find('[data-testid="layout-table"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="nav-section-admin-settings"]').exists()).toBe(true);
    expect(
      fetchMock.mock.calls.some((c) => String(c[0]) === '/api/admin/system-settings')
    ).toBe(false);

    // Open System Settings in Layout A, then switch A -> B -> stays on System Settings with 9 nav items
    await wrapper.find('[data-testid="nav-section-admin-settings"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="admin-settings-view"]').exists()).toBe(true);

    await wrapper.find('[data-testid="switch-layout-board"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="layout-board"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="admin-settings-view"]').exists()).toBe(true);
    expect(wrapper.findAll('.topnav button')).toHaveLength(9);
    expect(wrapper.find('[data-testid="nav-section-admin-settings"]').exists()).toBe(true);

    // Toggle EN <-> ZH and check Chinese label '系统设置'
    await wrapper.find('[data-testid="toggle-lang-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="nav-section-admin-settings"]').text()).toContain('系统设置');

    // Toggle dark/light theme cleanly
    const wasDark = document.documentElement.classList.contains('dark');
    await wrapper.find('[data-testid="toggle-theme-btn"]').trigger('click');
    expect(document.documentElement.classList.contains('dark')).toBe(!wasDark);

    wrapper.unmount();

    // Non-admin (lead in table, engineer in board) must NOT see nav-section-admin-settings or load settings
    for (const [role, layout] of [
      ['lead', 'table'],
      ['engineer', 'board'],
      ['viewer', 'table']
    ] as const) {
      let settingsFetched = false;
      const nonAdminFetch = vi.fn<typeof fetch>(async (input) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url === '/api/me') {
          return jsonResponse({
            username: `user.${role}`,
            role,
            layout,
            csrfToken: `csrf-${role}`
          } satisfies UserProfile);
        }
        if (url === '/api/dashboard') {
          return jsonResponse(emptyDashboard);
        }
        if (url === '/api/admin/system-settings') {
          settingsFetched = true;
          return emptyResponse(403);
        }
        throw new Error(`Unexpected fetch: ${url}`);
      });

      const nonAdminWrapper = mount(App, {
        props: { apiClient: createApiClient(nonAdminFetch) },
        attachTo: document.body
      });
      await flushPromises();
      expect(nonAdminWrapper.find('[data-testid="nav-section-admin-settings"]').exists()).toBe(
        false
      );
      expect(settingsFetched).toBe(false);
      nonAdminWrapper.unmount();

      // Store guard prevents non-admin selectSection('admin-settings')
      const store = createCentralStore(createApiClient(nonAdminFetch));
      await store.restoreSession();
      await store.selectSection('admin-settings');
      expect(store.activeSection.value).toBe('workspace');
      expect(settingsFetched).toBe(false);
    }
  });
});

describe('Admin System Settings GET/PUT contract, LDAP password rules, non-local read-only, reset, conflict & session safety', () => {
  it('sends only changed sections in PUT with CSRF header, preserves comma-containing LDAP DNs, enforces bind password replacement/clear rules, and never persists secrets', async () => {
    let serverState = makeSystemSettings();
    const putRequests: Array<{ body: Record<string, unknown>; csrf: string | null; diag: string | null }> = [];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.local',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-sys-local'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url === '/api/admin/system-settings') {
        return jsonResponse(serverState);
      }
      if (method === 'PUT' && url === '/api/admin/system-settings') {
        const headers = new Headers(init?.headers);
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        putRequests.push({
          body,
          csrf: headers.get('X-CSRF-Token'),
          diag: headers.get('X-DiagSpan')
        });

        const nextRevision = serverState.revision + 1;
        if (body.runtime) {
          serverState = {
            ...serverState,
            revision: nextRevision,
            runtime: body.runtime as typeof serverState.runtime
          };
        }
        if (body.device) {
          serverState = {
            ...serverState,
            revision: nextRevision,
            deviceRestartRequired: true,
            device: body.device as typeof serverState.device
          };
        }
        if (body.ldap) {
          const ldapIn = body.ldap as Record<string, unknown>;
          const nextHasPassword = ldapIn.clearBindPassword
            ? false
            : typeof ldapIn.bindPassword === 'string' && ldapIn.bindPassword.length > 0
              ? true
              : serverState.ldap.hasBindPassword;
          serverState = {
            ...serverState,
            revision: nextRevision,
            ldap: {
              enabled: Boolean(ldapIn.enabled),
              serverUrl: String(ldapIn.serverUrl ?? ''),
              searchBaseDn: String(ldapIn.searchBaseDn ?? ''),
              bindDn: String(ldapIn.bindDn ?? ''),
              userPrincipalDomain: String(ldapIn.userPrincipalDomain ?? ''),
              userFilterAttribute: String(ldapIn.userFilterAttribute ?? ''),
              timeoutSeconds: Number(ldapIn.timeoutSeconds),
              adminGroups: (ldapIn.adminGroups as string[]) ?? [],
              leadGroups: (ldapIn.leadGroups as string[]) ?? [],
              engineerGroups: (ldapIn.engineerGroups as string[]) ?? [],
              viewerGroups: (ldapIn.viewerGroups as string[]) ?? [],
              hasBindPassword: nextHasPassword
            }
          };
        }
        return jsonResponse(serverState);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    await wrapper.find('[data-testid="nav-section-admin-settings"]').trigger('click');
    await flushPromises();

    // Initially clean -> Save button disabled, deployment help & cert prereq visible
    const saveBtn = wrapper.find<HTMLButtonElement>('[data-testid="admin-settings-save-btn"]');
    expect(saveBtn.element.disabled).toBe(true);
    expect(wrapper.find('[data-testid="admin-settings-cert-prereq"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="admin-settings-deployment-help"]').exists()).toBe(true);

    // 1) Bounds validation: sessionTimeoutMinutes < 5 disables save
    await wrapper.find('[data-testid="admin-settings-runtime-session-timeout"]').setValue('3');
    await flushPromises();
    expect(saveBtn.element.disabled).toBe(true);

    // Set valid runtime value -> dirty badge appears, PUT sends ONLY { revision, runtime }
    await wrapper.find('[data-testid="admin-settings-runtime-session-timeout"]').setValue('90');
    await flushPromises();
    expect(wrapper.find('[data-testid="admin-settings-dirty-badge"]').exists()).toBe(true);
    expect(saveBtn.element.disabled).toBe(false);

    await saveBtn.trigger('click');
    await flushPromises();

    expect(putRequests).toHaveLength(1);
    expect(putRequests[0].csrf).toBe('csrf-sys-local');
    expect(putRequests[0].diag).toBe('1');
    expect(putRequests[0].body).toEqual({
      revision: 4,
      runtime: {
        sessionTimeoutMinutes: 90,
        loginPermitLimit: 10,
        loginWindowSeconds: 60,
        actionTimeoutSeconds: 15,
        actionCooldownMs: 1000
      }
    });
    expect(putRequests[0].body).not.toHaveProperty('device');
    expect(putRequests[0].body).not.toHaveProperty('ldap');
    expect(wrapper.find('[data-testid="admin-settings-notice"]').exists()).toBe(true);
    expect(saveBtn.element.disabled).toBe(true);

    // 2) Device section change -> PUT sends ONLY { revision, device } and shows restart-required banner
    await wrapper.find('[data-testid="admin-settings-device-approval-timeout"]').setValue('120');
    await flushPromises();
    await saveBtn.trigger('click');
    await flushPromises();

    expect(putRequests).toHaveLength(2);
    expect(putRequests[1].body).toEqual({
      revision: 5,
      device: {
        enabled: true,
        approvalTimeoutSeconds: 120,
        sessionLifetimeMinutes: 480,
        disconnectGraceSeconds: 30
      }
    });
    expect(putRequests[1].body).not.toHaveProperty('runtime');
    expect(putRequests[1].body).not.toHaveProperty('ldap');
    expect(wrapper.find('[data-testid="admin-settings-restart-required"]').exists()).toBe(true);

    // 3) LDAP group DN edit (commas preserved, one per line) without changing serverUrl/bindDn -> omits bindPassword & hasBindPassword
    await wrapper
      .find('[data-testid="admin-settings-ldap-admin-groups"]')
      .setValue(
        'CN=DiagSpan-Admins,OU=Groups,DC=example,DC=test\nCN=Ops, Lead,OU=Sec,DC=example,DC=test'
      );
    await flushPromises();
    await saveBtn.trigger('click');
    await flushPromises();

    expect(putRequests).toHaveLength(3);
    expect(putRequests[2].body).not.toHaveProperty('runtime');
    expect(putRequests[2].body).not.toHaveProperty('device');
    const ldapPayload3 = putRequests[2].body.ldap as Record<string, unknown>;
    expect(ldapPayload3).not.toHaveProperty('hasBindPassword');
    expect(ldapPayload3).not.toHaveProperty('bindPassword');
    expect(ldapPayload3).not.toHaveProperty('clearBindPassword');
    expect(ldapPayload3.adminGroups).toEqual([
      'CN=DiagSpan-Admins,OU=Groups,DC=example,DC=test',
      'CN=Ops, Lead,OU=Sec,DC=example,DC=test'
    ]);

    // 4) Because hasBindPassword is true, changing serverUrl (even while ldap.enabled === false) MUST block save until replacement or explicit clear!
    await wrapper
      .find('[data-testid="admin-settings-ldap-server-url"]')
      .setValue('ldaps://dc2.example.test:636');
    await flushPromises();
    expect(saveBtn.element.disabled).toBe(true);
    expect(
      wrapper.find('[data-testid="admin-settings-ldap-password-required-error"]').exists()
    ).toBe(true);

    // Provide replacement password -> save becomes enabled -> PUT includes bindPassword -> input cleared & never stored
    const pwInput = wrapper.find<HTMLInputElement>(
      '[data-testid="admin-settings-ldap-bind-password"]'
    );
    await pwInput.setValue('S3cret-Bind-Pass!');
    await flushPromises();
    expect(saveBtn.element.disabled).toBe(false);

    await saveBtn.trigger('click');
    await flushPromises();
    expect(putRequests).toHaveLength(4);
    const ldapPayload4 = putRequests[3].body.ldap as Record<string, unknown>;
    expect(ldapPayload4.serverUrl).toBe('ldaps://dc2.example.test:636');
    expect(ldapPayload4.bindPassword).toBe('S3cret-Bind-Pass!');
    expect(ldapPayload4).not.toHaveProperty('hasBindPassword');
    expect(pwInput.element.value).toBe('');
    expect(JSON.stringify(window.localStorage)).not.toContain('S3cret-Bind-Pass!');

    // 5) Change bindDn + check clearBindPassword -> PUT sends clearBindPassword: true and omits bindPassword
    await wrapper
      .find('[data-testid="admin-settings-ldap-bind-dn"]')
      .setValue('CN=svc-new,OU=ServiceAccounts,DC=example,DC=test');
    await flushPromises();
    expect(saveBtn.element.disabled).toBe(true);

    await wrapper.find('[data-testid="admin-settings-ldap-clear-password"]').setValue(true);
    await flushPromises();
    expect(saveBtn.element.disabled).toBe(false);

    await saveBtn.trigger('click');
    await flushPromises();
    expect(putRequests).toHaveLength(5);
    const ldapPayload5 = putRequests[4].body.ldap as Record<string, unknown>;
    expect(ldapPayload5.clearBindPassword).toBe(true);
    expect(ldapPayload5).not.toHaveProperty('bindPassword');

    wrapper.unmount();
  });

  it('keeps LDAP read-only and hides full reset for non-local admins while allowing runtime/device updates', async () => {
    let lastPut: Record<string, unknown> | null = null;
    const serverState = makeSystemSettings({ canEditLdap: false });

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'dir.admin',
          role: 'admin',
          layout: 'board',
          csrfToken: 'csrf-dir-admin'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url === '/api/admin/system-settings') {
        return jsonResponse(serverState);
      }
      if (method === 'PUT' && url === '/api/admin/system-settings') {
        lastPut = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return jsonResponse({
          ...serverState,
          revision: serverState.revision + 1,
          runtime: (lastPut.runtime as typeof serverState.runtime) ?? serverState.runtime
        });
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    await wrapper.find('[data-testid="nav-section-admin-settings"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="admin-settings-ldap-readonly"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="admin-settings-reset-btn"]').exists()).toBe(false);
    expect(
      wrapper.find<HTMLInputElement>('[data-testid="admin-settings-ldap-server-url"]').element
        .disabled
    ).toBe(true);
    expect(
      wrapper.find<HTMLInputElement>('[data-testid="admin-settings-ldap-bind-password"]').element
        .disabled
    ).toBe(true);

    // Can still update runtime
    await wrapper.find('[data-testid="admin-settings-runtime-action-cooldown"]').setValue('2500');
    await wrapper.find('[data-testid="admin-settings-save-btn"]').trigger('click');
    await flushPromises();

    expect(lastPut).toMatchObject({
      revision: 4,
      runtime: { actionCooldownMs: 2500 }
    });
    expect(lastPut).not.toHaveProperty('ldap');

    wrapper.unmount();
  });

  it('supports confirmed full reset for local emergency admin and 409 conflict reload flow', async () => {
    let serverState = makeSystemSettings({ revision: 7 });
    let returnConflictOnce = true;
    const putBodies: Array<Record<string, unknown>> = [];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.local',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-reset-conflict'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url === '/api/admin/system-settings') {
        return jsonResponse(serverState);
      }
      if (method === 'PUT' && url === '/api/admin/system-settings') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        putBodies.push(body);
        if (returnConflictOnce) {
          returnConflictOnce = false;
          serverState = makeSystemSettings({
            revision: 9,
            runtime: {
              ...serverState.runtime,
              loginPermitLimit: 25
            }
          });
          return emptyResponse(409);
        }
        if (body.reset === true) {
          serverState = makeSystemSettings({
            revision: 10,
            deviceRestartRequired: true,
            ldap: {
              enabled: false,
              serverUrl: '',
              searchBaseDn: '',
              bindDn: '',
              userPrincipalDomain: '',
              userFilterAttribute: 'sAMAccountName',
              timeoutSeconds: 10,
              adminGroups: [],
              leadGroups: [],
              engineerGroups: [],
              viewerGroups: [],
              hasBindPassword: false
            }
          });
          return jsonResponse(serverState);
        }
        return jsonResponse(serverState);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    await wrapper.find('[data-testid="nav-section-admin-settings"]').trigger('click');
    await flushPromises();

    // Trigger 409 conflict on save
    await wrapper.find('[data-testid="admin-settings-runtime-login-limit"]').setValue('30');
    await wrapper.find('[data-testid="admin-settings-save-btn"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="admin-settings-conflict-banner"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="admin-settings-reload-btn"]').exists()).toBe(true);

    // Click Reload latest -> fetches revision 9 and updates input to 25
    await wrapper.find('[data-testid="admin-settings-reload-btn"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="admin-settings-conflict-banner"]').exists()).toBe(false);
    expect(
      wrapper.find<HTMLInputElement>('[data-testid="admin-settings-runtime-login-limit"]').element
        .value
    ).toBe('25');

    // Full reset requires explicit confirmation checkbox inside dialog
    await wrapper.find('[data-testid="admin-settings-reset-btn"]').trigger('click');
    await flushPromises();

    const confirmBtn = document.body.querySelector<HTMLButtonElement>(
      '[data-testid="admin-settings-reset-confirm-btn"]'
    );
    expect(confirmBtn).not.toBeNull();
    expect(confirmBtn?.disabled).toBe(true);

    document.body
      .querySelector<HTMLInputElement>('[data-testid="admin-settings-reset-confirm-checkbox"]')!
      .click();
    await flushPromises();
    expect(confirmBtn?.disabled).toBe(false);

    confirmBtn!.click();
    await flushPromises();

    expect(putBodies[putBodies.length - 1]).toEqual({ revision: 9, reset: true });
    expect(document.body.querySelector('[data-testid="admin-settings-reset-dialog"]')).toBeNull();
    expect(wrapper.find('[data-testid="admin-settings-notice"]').exists()).toBe(true);
    expect(
      wrapper.find<HTMLInputElement>('[data-testid="admin-settings-ldap-server-url"]').element.value
    ).toBe('');

    wrapper.unmount();
  });

  it('clears cached settings and discards stale async responses on logout, 401, and 403', async () => {
    const slowGet = deferred<Response>();
    let getCalls = 0;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.local',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-safe'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url === '/api/admin/system-settings') {
        getCalls += 1;
        if (getCalls === 1) return jsonResponse(makeSystemSettings());
        if (getCalls === 2) return emptyResponse(403);
        return slowGet.promise;
      }
      if (method === 'POST' && url === '/api/logout') {
        return emptyResponse(204);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const store = createCentralStore(createApiClient(fetchMock));
    await store.restoreSession();
    await store.selectSection('admin-settings');
    expect(store.adminSystemSettings.value).not.toBeNull();

    // 403 clears cached system settings
    await store.refreshAdminSystemSettings();
    expect(store.adminSystemSettings.value).toBeNull();
    expect(store.adminSystemSettingsErrorKey.value).toBe('adminSettingsErrorForbidden');

    // Start slow GET then sign out -> stale response discarded
    const pending = store.refreshAdminSystemSettings();
    await store.signOut();
    slowGet.resolve(jsonResponse(makeSystemSettings()));
    expect(await pending).toBe(false);
    expect(store.adminSystemSettings.value).toBeNull();

    // API client rejects null string/array fields in GET /api/admin/system-settings
    const badClient = createApiClient(
      vi.fn<typeof fetch>(async () =>
        jsonResponse({
          ...makeSystemSettings(),
          ldap: {
            ...makeSystemSettings().ldap,
            serverUrl: null
          }
        })
      )
    );
    await expect(badClient.getAdminSystemSettings()).rejects.toMatchObject({
      code: 'invalid_response'
    });
  });
});
