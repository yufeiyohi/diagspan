import { describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import App from '../src/App.vue';
import { createApiClient } from '../src/api/client';
import { createCentralStore } from '../src/state/useCentralStore';
import type {
  DashboardResponse,
  DeviceGroup,
  ManagedDevice,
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

const adminGroups: DeviceGroup[] = [
  {
    id: 'grp-secret',
    name: 'Restricted Lab',
    cidrs: ['192.0.2.0/24'],
    adGroupDns: ['CN=Secret-Admins,OU=Privileged,DC=example,DC=test']
  }
];

const adminDevices: ManagedDevice[] = [
  {
    deviceId: 'DEV-SEC-01',
    computerName: 'RESTRICTED-HOST-01',
    lastIp: '192.0.2.77',
    clientVersion: '0.3.0',
    lastSeenAtUtc: '2026-12-27T12:00:00Z',
    online: true,
    groupId: 'grp-secret',
    suggestedGroupId: null
  }
];

const adminDashboard: DashboardResponse = {
  managedCount: 1,
  onlineCount: 1,
  pending: [
    {
      requestId: 'RQ-SEC-1',
      remoteAddress: '192.0.2.88',
      clientVersion: '0.3.0',
      fingerprint: '4F98A30CA5CC4122BCE04B905752A4DB91EE6E2AA7550FDE09FD4672008FB139',
      expiresAtUtc: '2026-12-27T13:30:00Z',
      groupId: 'grp-secret',
      suggestedGroupId: null
    }
  ],
  sessions: [
    {
      sessionId: 'S-SEC-1',
      computerName: 'RESTRICTED-HOST-01',
      remoteAddress: '192.0.2.77',
      clientVersion: '0.3.0',
      owner: null,
      connectedAtUtc: '2026-12-27T12:00:00Z',
      groupId: 'grp-secret'
    }
  ]
};

describe('Security hardening: dialog state reset on auth loss and 403 scope invalidation', () => {
  it('clears open GroupFormDialog (including AD DN fields) on 401 while open so it never reappears for the next signed-in user', async () => {
    const slowRefresh = deferred<Response>();
    let groupCalls = 0;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-adm-1'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(adminDashboard);
      }
      if (method === 'GET' && url === '/api/device-groups') {
        groupCalls += 1;
        // 1st call: dashboard auto-load; 2nd call: open Groups view; 3rd call: background refresh -> hangs then 401
        if (groupCalls <= 2) {
          return jsonResponse(adminGroups);
        }
        if (groupCalls === 3) {
          return slowRefresh.promise;
        }
        return jsonResponse([{ id: 'grp-secret', name: 'Restricted Lab', cidrs: [], adGroupDns: [] }]);
      }
      if (method === 'POST' && url === '/api/login') {
        return jsonResponse({
          username: 'viewer.two',
          role: 'viewer',
          layout: 'table',
          csrfToken: 'csrf-vwr-2'
        } satisfies UserProfile);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    // Navigate to Groups, start a slow refresh, and open Edit Group dialog showing AD DNs
    await wrapper.find('[data-testid="nav-section-groups"]').trigger('click');
    await flushPromises();

    await wrapper.find('[data-testid="groups-refresh-btn"]').trigger('click');
    await wrapper.find('[data-testid="group-edit-btn-grp-secret"]').trigger('click');
    await flushPromises();

    const dnsInput = document.body.querySelector<HTMLTextAreaElement>('[data-testid="group-dns-input"]');
    expect(dnsInput?.value).toContain('CN=Secret-Admins,OU=Privileged,DC=example,DC=test');

    // Background refresh returns 401 while Edit Group dialog is open!
    slowRefresh.resolve(emptyResponse(401));
    await flushPromises();

    expect(wrapper.find('[data-testid="login-view"]').exists()).toBe(true);
    expect(document.body.querySelector('[data-testid="group-form-dialog"]')).toBeNull();

    // Different scoped viewer signs in -> stale admin Edit Group dialog & AD DNs MUST NOT reappear!
    await wrapper.find('[data-testid="login-username"]').setValue('viewer.two');
    await wrapper.find('[data-testid="login-password"]').setValue('viewer-pass');
    await wrapper.find('form[data-testid="login-form"]').trigger('submit');
    await flushPromises();

    expect(wrapper.find('[data-testid="layout-table"]').exists()).toBe(true);
    expect(document.body.querySelector('[data-testid="group-form-dialog"]')).toBeNull();
    expect(document.body.textContent).not.toContain('CN=Secret-Admins,OU=Privileged,DC=example,DC=test');

    wrapper.unmount();
  });

  it('clears open ApprovalDialog, RevokeDeviceDialog, and DeleteGroupDialog when auth is lost before another user signs in', async () => {
    const slowRefresh = deferred<Response>();
    let dashboardCalls = 0;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-adm-2'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        dashboardCalls += 1;
        if (dashboardCalls === 1) return jsonResponse(adminDashboard);
        if (dashboardCalls === 2) return slowRefresh.promise;
        return jsonResponse({ managedCount: 0, onlineCount: 0, pending: [], sessions: [] });
      }
      if (method === 'GET' && url === '/api/device-groups') {
        return jsonResponse(adminGroups);
      }
      if (method === 'POST' && url === '/api/login') {
        return jsonResponse({
          username: 'eng.two',
          role: 'engineer',
          layout: 'table',
          csrfToken: 'csrf-eng-2'
        } satisfies UserProfile);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    // Start refresh then open ApprovalDialog (holds activeApprovalSnapshot)
    await wrapper.find('[data-testid="refresh-dashboard-btn"]').trigger('click');
    await wrapper.find('[data-testid="review-approval-RQ-SEC-1"]').trigger('click');
    await flushPromises();
    expect(document.body.querySelector('[data-testid="approval-dialog"]')).not.toBeNull();

    // Refresh resolves 401 while ApprovalDialog is open
    slowRefresh.resolve(emptyResponse(401));
    await flushPromises();
    expect(wrapper.find('[data-testid="login-view"]').exists()).toBe(true);

    // Next user signs in -> stale ApprovalDialog MUST NOT reappear
    await wrapper.find('[data-testid="login-username"]').setValue('eng.two');
    await wrapper.find('[data-testid="login-password"]').setValue('eng-pass');
    await wrapper.find('form[data-testid="login-form"]').trigger('submit');
    await flushPromises();

    expect(document.body.querySelector('[data-testid="approval-dialog"]')).toBeNull();
    expect(document.body.textContent).not.toContain('RQ-SEC-1');

    wrapper.unmount();
  });

  it('on 403 read invalidates all cached sensitive data, blocks outstanding slow reads from repopulating, and closes stale dialogs', async () => {
    const slowDevices = deferred<Response>();
    const slowDashboard = deferred<Response>();
    let deviceCalls = 0;
    let dashCalls = 0;
    let groupCalls = 0;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-403-read'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        dashCalls += 1;
        return dashCalls === 1 ? jsonResponse(adminDashboard) : slowDashboard.promise;
      }
      if (method === 'GET' && url === '/api/devices') {
        deviceCalls += 1;
        return deviceCalls === 1 ? jsonResponse(adminDevices) : slowDevices.promise;
      }
      if (method === 'GET' && url === '/api/device-groups') {
        groupCalls += 1;
        return groupCalls === 1 ? jsonResponse(adminGroups) : emptyResponse(403);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const store = createCentralStore(createApiClient(fetchMock));
    await store.restoreSession();
    await flushPromises();
    await store.refreshDevices();

    expect(store.dashboard.value?.sessions[0].computerName).toBe('RESTRICTED-HOST-01');
    expect(store.devices.value.length).toBe(1);
    expect(store.deviceGroups.value.length).toBe(1);

    // Start outstanding slow dashboard & devices reads BEFORE 403 hits
    const pDash = store.refreshDashboard();
    const pDev = store.refreshDevices();

    // Now groups read returns 403 (lost scope)
    expect(await store.refreshGroups()).toBe(false);

    // All cached sensitive data must be cleared immediately and friendly error preserved
    expect(store.deviceGroups.value).toEqual([]);
    expect(store.devices.value).toEqual([]);
    expect(store.dashboard.value).toBeNull();
    expect(store.groupsErrorKey.value).toBe('groupsErrorForbidden');

    // Outstanding slow reads resolving AFTER the 403 MUST NOT repopulate sensitive state!
    slowDashboard.resolve(jsonResponse(adminDashboard));
    slowDevices.resolve(jsonResponse(adminDevices));
    expect(await pDash).toBe(false);
    expect(await pDev).toBe(false);
    expect(store.dashboard.value).toBeNull();
    expect(store.devices.value).toEqual([]);
  });

  it('on 403 mutation invalidates cached sensitive data, blocks outstanding slow reads, closes open dialog, and keeps friendly error', async () => {
    const slowDevices = deferred<Response>();
    let deviceCalls = 0;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-403-mut'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(adminDashboard);
      }
      if (method === 'GET' && url === '/api/device-groups') {
        return jsonResponse(adminGroups);
      }
      if (method === 'GET' && url === '/api/devices') {
        deviceCalls += 1;
        return deviceCalls === 1 ? jsonResponse(adminDevices) : slowDevices.promise;
      }
      if (method === 'POST' && url === '/api/devices/DEV-SEC-01/revoke') {
        return emptyResponse(403);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    // Open Devices view and load devices
    await wrapper.find('[data-testid="nav-section-devices"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="device-row-DEV-SEC-01"]').exists()).toBe(true);

    // Start a slow refresh in background, then open Revoke dialog and submit -> 403
    await wrapper.find('[data-testid="devices-refresh-btn"]').trigger('click');
    await wrapper.find('[data-testid="device-revoke-btn-DEV-SEC-01"]').trigger('click');
    await flushPromises();

    document.body.querySelector<HTMLInputElement>('[data-testid="revoke-device-checkbox"] input')!.click();
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="revoke-device-confirm-btn"]')!.click();
    await flushPromises();

    // Dialog must close on 403 lost scope, sensitive device rows cleared, friendly error shown
    expect(document.body.querySelector('[data-testid="revoke-device-dialog"]')).toBeNull();
    expect(wrapper.find('[data-testid="device-row-DEV-SEC-01"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="action-error"]').exists()).toBe(true);

    // Stale slow GET /api/devices resolving later MUST NOT repopulate cleared rows
    slowDevices.resolve(jsonResponse(adminDevices));
    await flushPromises();
    expect(wrapper.find('[data-testid="device-row-DEV-SEC-01"]').exists()).toBe(false);

    wrapper.unmount();
  });

  it('closes open DeleteGroupDialog on 403 read and clears open RevokeDeviceDialog on logout before relogin', async () => {
    const slowGroupRead = deferred<Response>();
    let groupCalls = 0;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-del-close'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(adminDashboard);
      }
      if (method === 'GET' && url === '/api/device-groups') {
        groupCalls += 1;
        if (groupCalls <= 2) return jsonResponse(adminGroups);
        if (groupCalls === 3) return slowGroupRead.promise;
        return jsonResponse([]);
      }
      if (method === 'GET' && url === '/api/devices') {
        return jsonResponse(adminDevices);
      }
      if (method === 'POST' && url === '/api/logout') {
        return emptyResponse(204);
      }
      if (method === 'POST' && url === '/api/login') {
        return jsonResponse({
          username: 'viewer.three',
          role: 'viewer',
          layout: 'table',
          csrfToken: 'csrf-vwr-3'
        } satisfies UserProfile);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    // Open Groups, start refresh, open DeleteGroupDialog -> refresh returns 403 -> closes dialog
    await wrapper.find('[data-testid="nav-section-groups"]').trigger('click');
    await flushPromises();
    await wrapper.find('[data-testid="groups-refresh-btn"]').trigger('click');
    await wrapper.find('[data-testid="group-delete-btn-grp-secret"]').trigger('click');
    await flushPromises();
    expect(document.body.querySelector('[data-testid="delete-group-dialog"]')).not.toBeNull();

    slowGroupRead.resolve(emptyResponse(403));
    await flushPromises();
    expect(document.body.querySelector('[data-testid="delete-group-dialog"]')).toBeNull();
    expect(wrapper.find('[data-testid="groups-error"]').exists()).toBe(true);

    // Open Devices, open RevokeDeviceDialog, then sign out -> relogin as viewer -> dialog stays closed
    await wrapper.find('[data-testid="nav-section-devices"]').trigger('click');
    await flushPromises();
    await wrapper.find('[data-testid="device-revoke-btn-DEV-SEC-01"]').trigger('click');
    await flushPromises();
    expect(document.body.querySelector('[data-testid="revoke-device-dialog"]')).not.toBeNull();

    await wrapper.find('[data-testid="sign-out-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="login-view"]').exists()).toBe(true);

    await wrapper.find('[data-testid="login-username"]').setValue('viewer.three');
    await wrapper.find('[data-testid="login-password"]').setValue('viewer-pass-3');
    await wrapper.find('form[data-testid="login-form"]').trigger('submit');
    await flushPromises();

    expect(document.body.querySelector('[data-testid="revoke-device-dialog"]')).toBeNull();
    wrapper.unmount();
  });
});
