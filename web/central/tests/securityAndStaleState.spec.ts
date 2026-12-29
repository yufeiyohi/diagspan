import { describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import App from '../src/App.vue';
import { createApiClient } from '../src/api/client';
import { createCentralStore } from '../src/state/useCentralStore';
import type { DashboardResponse, UserProfile } from '../src/types/api';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' }
  });
}

function emptyResponse(status = 204): Response {
  return new Response(null, { status });
}

function htmlProxyResponse(): Response {
  return new Response('<!doctype html><html><body>Reverse proxy login page</body></html>', {
    status: 200,
    headers: { 'Content-Type': 'text/html' }
  });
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

const userADashboard: DashboardResponse = {
  managedCount: 99,
  onlineCount: 1,
  pending: [],
  sessions: [
    {
      sessionId: 'S-A1',
      computerName: 'USER-A-SENSITIVE-HOST',
      remoteAddress: '192.0.2.101',
      clientVersion: '0.3.0',
      owner: 'admin.one',
      connectedAtUtc: '2026-12-27T08:00:00Z'
    }
  ]
};

const userBDashboard: DashboardResponse = {
  managedCount: 5,
  onlineCount: 1,
  pending: [],
  sessions: [
    {
      sessionId: 'S-B1',
      computerName: 'USER-B-SCOPED-HOST',
      remoteAddress: '198.51.100.55',
      clientVersion: '0.3.0',
      owner: null,
      connectedAtUtc: '2026-12-27T08:55:00Z'
    }
  ]
};

describe('API 204 strictness against reverse proxy 200 HTML', () => {
  it('rejects 200 HTML responses on approve, reject, claim, release, and logout while preserving csrfToken on failed logout', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'lead.one',
          role: 'lead',
          layout: 'table',
          csrfToken: 'csrf-strict-204'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(htmlProxyResponse())
      .mockResolvedValueOnce(htmlProxyResponse())
      .mockResolvedValueOnce(htmlProxyResponse())
      .mockResolvedValueOnce(htmlProxyResponse())
      .mockResolvedValueOnce(htmlProxyResponse())
      .mockResolvedValueOnce(emptyResponse(204));

    const api = createApiClient(fetchMock);
    await api.getMe();

    await expect(api.approveRequest('RQ-1')).rejects.toMatchObject({
      code: 'invalid_response',
      status: 200
    });
    await expect(api.rejectRequest('RQ-1')).rejects.toMatchObject({
      code: 'invalid_response',
      status: 200
    });
    await expect(api.claimSession('S-1')).rejects.toMatchObject({
      code: 'invalid_response',
      status: 200
    });
    await expect(api.releaseSession('S-1')).rejects.toMatchObject({
      code: 'invalid_response',
      status: 200
    });
    await expect(api.logout()).rejects.toMatchObject({
      code: 'invalid_response',
      status: 200
    });

    // Retry logout must still carry the in-memory CSRF token and succeed on 204
    await expect(api.logout()).resolves.toBeUndefined();
    const [, retryInit] = fetchMock.mock.calls[6];
    expect(new Headers(retryInit?.headers).get('X-CSRF-Token')).toBe('csrf-strict-204');
  });
});

describe('Stale dashboard isolation, 403 data clearing, and honest logout failures', () => {
  it('ignores stale in-flight dashboard response from prior session after logout and relogin', async () => {
    const slowDashboardA = deferred<Response>();

    const fetchMock = vi
      .fn<typeof fetch>()
      // 1. /api/me -> User A
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-a'
        } satisfies UserProfile)
      )
      // 2. /api/dashboard (User A) -> hangs
      .mockReturnValueOnce(slowDashboardA.promise)
      // 3. /api/logout -> 204
      .mockResolvedValueOnce(emptyResponse(204))
      // 4. /api/login -> User B
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'robin.eng',
          role: 'engineer',
          layout: 'board',
          csrfToken: 'csrf-b'
        } satisfies UserProfile)
      )
      // 5. /api/dashboard (User B) -> resolves immediately
      .mockResolvedValueOnce(jsonResponse(userBDashboard));

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    // User A signs out while their dashboard fetch is still in flight
    await wrapper.find('[data-testid="sign-out-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="login-view"]').exists()).toBe(true);

    // User B logs in and loads User B's dashboard
    await wrapper.find('[data-testid="login-username"]').setValue('robin.eng');
    await wrapper.find('[data-testid="login-password"]').setValue('test-pass-b');
    await wrapper.find('form[data-testid="login-form"]').trigger('submit');
    await flushPromises();

    expect(wrapper.find('[data-testid="layout-board"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('USER-B-SCOPED-HOST');

    // Now User A's stale dashboard response finally arrives — must be ignored!
    slowDashboardA.resolve(jsonResponse(userADashboard));
    await flushPromises();

    expect(wrapper.text()).toContain('USER-B-SCOPED-HOST');
    expect(wrapper.text()).not.toContain('USER-A-SENSITIVE-HOST');
  });

  it('ignores stale in-flight dashboard response after 401 session expiry', async () => {
    const slowRefresh = deferred<Response>();

    const fetchMock = vi
      .fn<typeof fetch>()
      // 1. /api/me
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-exp'
        } satisfies UserProfile)
      )
      // 2. Initial /api/dashboard
      .mockResolvedValueOnce(jsonResponse(userBDashboard))
      // 3. Manual refresh /api/dashboard -> hangs
      .mockReturnValueOnce(slowRefresh.promise)
      // 4. Claim session -> 401 session expired
      .mockResolvedValueOnce(emptyResponse(401));

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    // Start slow refresh, then hit 401 on claim
    await wrapper.find('[data-testid="refresh-dashboard-btn"]').trigger('click');
    await wrapper.find('[data-testid="claim-session-S-B1"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="login-view"]').exists()).toBe(true);

    // Stale dashboard resolves after 401 -> must not restore data or leave login
    slowRefresh.resolve(jsonResponse(userADashboard));
    await flushPromises();

    expect(wrapper.find('[data-testid="login-view"]').exists()).toBe(true);
    expect(wrapper.text()).not.toContain('USER-A-SENSITIVE-HOST');
  });

  it('keeps store.dashboard null when a stale refresh resolves after 401 expiry', async () => {
    const slowRefresh = deferred<Response>();
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-store-exp'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(userBDashboard))
      .mockReturnValueOnce(slowRefresh.promise)
      .mockResolvedValueOnce(emptyResponse(401));

    const store = createCentralStore(createApiClient(fetchMock));
    await store.restoreSession();
    expect(store.dashboard.value?.sessions[0].computerName).toBe('USER-B-SCOPED-HOST');

    const staleRefreshPromise = store.refreshDashboard();
    await store.claimSession('S-B1');
    expect(store.phase.value).toBe('unauthenticated');
    expect(store.dashboard.value).toBeNull();

    slowRefresh.resolve(jsonResponse(userADashboard));
    expect(await staleRefreshPromise).toBe(false);
    expect(store.phase.value).toBe('unauthenticated');
    expect(store.dashboard.value).toBeNull();
  });

  it('clears cached dashboard data when GET /api/dashboard returns 403 Forbidden', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-403'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(userADashboard))
      .mockResolvedValueOnce(emptyResponse(403));

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    expect(wrapper.text()).toContain('USER-A-SENSITIVE-HOST');
    expect(wrapper.find('[data-testid="metric-managed"]').text()).toContain('99');

    // Refresh returns 403 -> clears prior data and shows error
    await wrapper.find('[data-testid="refresh-dashboard-btn"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="dashboard-error"]').exists()).toBe(true);
    expect(wrapper.text()).not.toContain('USER-A-SENSITIVE-HOST');
    expect(wrapper.find('[data-testid="metric-managed"]').text()).toContain('0');
  });

  it('shows logout failure error and keeps user authenticated when logout fails due to network error, allowing retry', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'lead.one',
          role: 'lead',
          layout: 'table',
          csrfToken: 'csrf-logout-retry'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(userADashboard))
      // First logout fails due to network outage
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      // Second logout succeeds with 204
      .mockResolvedValueOnce(emptyResponse(204));

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    await wrapper.find('[data-testid="sign-out-btn"]').trigger('click');
    await flushPromises();

    // Must NOT pretend logout succeeded; must show error while staying signed in
    expect(wrapper.find('[data-testid="login-view"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="layout-table"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="action-error"]').exists()).toBe(true);

    // Retrying sign-out still sends CSRF token and succeeds on 204
    await wrapper.find('[data-testid="sign-out-btn"]').trigger('click');
    await flushPromises();

    const [, retryInit] = fetchMock.mock.calls[3];
    expect(new Headers(retryInit?.headers).get('X-CSRF-Token')).toBe('csrf-logout-retry');
    expect(wrapper.find('[data-testid="login-view"]').exists()).toBe(true);
  });
});
