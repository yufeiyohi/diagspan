import { describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { version } from '../package.json';
import App from '../src/App.vue';
import { createApiClient } from '../src/api/client';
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

const sampleDashboard: DashboardResponse = {
  managedCount: 42,
  onlineCount: 2,
  pending: [],
  sessions: [
    {
      sessionId: 'sess-101',
      computerName: 'LAB-PC-0001',
      remoteAddress: '192.0.2.15',
      clientVersion: '0.3.0',
      owner: null,
      connectedAtUtc: '2026-12-27T08:15:00Z'
    },
    {
      sessionId: 'sess-102',
      computerName: 'LAB-LT-0002',
      remoteAddress: '198.51.100.22',
      clientVersion: '0.3.0',
      owner: 'engineer.one',
      connectedAtUtc: '2026-12-27T08:20:00Z'
    }
  ]
};

describe('Authentication, session restore, and per-account layout persistence', () => {
  it('shows login screen on 401 from /api/me, signs in with local or ldap, and never writes credentials to localStorage', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(emptyResponse(401))
      .mockResolvedValueOnce(emptyResponse(401))
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'local.admin',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-a1'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(sampleDashboard));

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    // Renders login view with original DiagSpan icon and no prefilled password
    const loginView = wrapper.find('[data-testid="login-view"]');
    expect(loginView.exists()).toBe(true);
    const loginVersion = loginView.find('[data-testid="central-version"]');
    expect(loginVersion.exists()).toBe(true);
    expect(loginVersion.text()).toBe(`v${version}`);
    expect(wrapper.find('img[data-testid="brand-icon"]').exists()).toBe(true);
    const usernameInput = wrapper.find<HTMLInputElement>('[data-testid="login-username"]');
    const passwordInput = wrapper.find<HTMLInputElement>('[data-testid="login-password"]');
    expect(usernameInput.element.value).toBe('');
    expect(passwordInput.element.value).toBe('');

    // Attempt failed LDAP login -> shows generic 401 error
    await usernameInput.setValue('bad.user');
    await passwordInput.setValue('wrong-secret');
    await wrapper.find('form[data-testid="login-form"]').trigger('submit');
    await flushPromises();

    expect(wrapper.find('[data-testid="login-error"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="login-view"]').exists()).toBe(true);

    // Switch provider to local and sign in
    await wrapper.find('[data-testid="provider-local"]').trigger('click');
    await usernameInput.setValue('local.admin');
    await passwordInput.setValue('valid-local-pass');
    await wrapper.find('form[data-testid="login-form"]').trigger('submit');
    await flushPromises();

    // Verifies POST /api/login payload used provider: local and no X-CSRF-Token
    const [, loginInit] = fetchMock.mock.calls[2];
    expect(JSON.parse(String(loginInit?.body))).toEqual({
      username: 'local.admin',
      password: 'valid-local-pass',
      provider: 'local'
    });
    expect(new Headers(loginInit?.headers).has('X-CSRF-Token')).toBe(false);

    // Enters Layout A (table) for admin
    const tableView = wrapper.find('[data-testid="layout-table"]');
    expect(tableView.exists()).toBe(true);
    const tableVersion = tableView.find('[data-testid="central-version"]');
    expect(tableVersion.exists()).toBe(true);
    expect(tableVersion.text()).toBe(`v${version}`);
    expect(wrapper.find('[data-testid="layout-board"]').exists()).toBe(false);

    // Ensure no tokens/passwords/usernames were written to localStorage
    const dumpedStorage = JSON.stringify(window.localStorage);
    expect(dumpedStorage).not.toContain('csrf-a1');
    expect(dumpedStorage).not.toContain('valid-local-pass');
    expect(dumpedStorage).not.toContain('local.admin');
  });

  it('restores engineer default board layout on /api/me and supports sign out', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'engineer.one',
          role: 'engineer',
          layout: null,
          csrfToken: 'csrf-e1'
        } as unknown as UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(sampleDashboard))
      .mockResolvedValueOnce(emptyResponse(204));

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    const boardView = wrapper.find('[data-testid="layout-board"]');
    expect(boardView.exists()).toBe(true);
    const boardVersion = boardView.find('[data-testid="central-version"]');
    expect(boardVersion.exists()).toBe(true);
    expect(boardVersion.text()).toBe(`v${version}`);
    expect(wrapper.find('[data-testid="board-lane-pending"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="board-lane-unclaimed"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="board-lane-mine"]').exists()).toBe(true);

    // Sign out
    await wrapper.find('[data-testid="sign-out-btn"]').trigger('click');
    await flushPromises();

    expect(fetchMock.mock.calls[2][0]).toBe('/api/logout');
    expect(wrapper.find('[data-testid="login-view"]').exists()).toBe(true);
  });

  it('persists layout switch via PUT /api/me/layout and accurately preserves prior layout on failure', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'lead.one',
          role: 'lead',
          layout: 'table',
          csrfToken: 'csrf-l1'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(sampleDashboard))
      // First layout switch fails with 500
      .mockResolvedValueOnce(emptyResponse(500))
      // Second layout switch succeeds
      .mockResolvedValueOnce(jsonResponse({ layout: 'board' }));

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    expect(wrapper.find('[data-testid="layout-table"]').exists()).toBe(true);

    // Attempt switch to board -> API fails -> stays on table and shows error!
    await wrapper.find('[data-testid="switch-layout-board"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="layout-table"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="layout-board"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="layout-error"]').exists()).toBe(true);

    // Retry switch to board -> succeeds -> transitions to board and clears error
    await wrapper.find('[data-testid="switch-layout-board"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="layout-board"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="layout-error"]').exists()).toBe(false);
  });

  it('shows offline/error state with retry when session restore fails with network error', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockResolvedValueOnce(emptyResponse(401));

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    expect(wrapper.find('[data-testid="boot-error"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="login-view"]').exists()).toBe(false);

    await wrapper.find('[data-testid="boot-retry-btn"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="login-view"]').exists()).toBe(true);
  });
});
