import { afterEach, describe, expect, it, vi } from 'vitest';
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

const sampleGroups: DeviceGroup[] = [
  {
    id: 'grp-east',
    name: 'Site East',
    cidrs: ['192.0.2.0/24'],
    adGroupDns: ['CN=East-Support,OU=Groups,DC=example,DC=test']
  },
  {
    id: 'grp-west',
    name: 'Site West',
    cidrs: ['198.51.100.0/24'],
    adGroupDns: ['CN=West-Support,OU=Groups,DC=example,DC=test']
  }
];

const sampleDevices: ManagedDevice[] = [
  {
    deviceId: 'DEV-HEX-0001',
    computerName: 'EAST-PC-01',
    lastIp: '192.0.2.11',
    clientVersion: '0.3.0',
    lastSeenAtUtc: '2026-12-27T12:10:00Z',
    online: true,
    groupId: 'grp-east',
    suggestedGroupId: null
  },
  {
    deviceId: 'DEV-HEX-0002',
    computerName: 'WEST-LT-02',
    lastIp: '198.51.100.44',
    clientVersion: '0.3.0',
    lastSeenAtUtc: '2026-12-26T22:00:00Z',
    online: false,
    groupId: null,
    suggestedGroupId: 'grp-west'
  }
];

const sampleM2Dashboard: DashboardResponse = {
  managedCount: 2,
  onlineCount: 1,
  pending: [
    {
      requestId: 'RQ-M2-1',
      remoteAddress: '198.51.100.90',
      clientVersion: '0.3.0',
      fingerprint: '4F98A30CA5CC4122BCE04B905752A4DB91EE6E2AA7550FDE09FD4672008FB139',
      expiresAtUtc: '2026-12-27T12:50:00Z',
      groupId: null,
      suggestedGroupId: 'grp-west'
    }
  ],
  sessions: [
    {
      sessionId: 'S-M2-1',
      computerName: 'EAST-PC-01',
      remoteAddress: '192.0.2.11',
      clientVersion: '0.3.0',
      owner: 'jamie.eng',
      connectedAtUtc: '2026-12-27T12:00:00Z',
      groupId: 'grp-east'
    }
  ]
};

function createRouterFetch(
  handlers: Record<string, (init?: RequestInit) => Promise<Response> | Response>
): typeof fetch {
  return vi.fn<typeof fetch>(async (input, init) => {
    const url = typeof input === 'string' ? input : input.toString();
    const method = (init?.method ?? 'GET').toUpperCase();
    const key = `${method} ${url}`;
    const handler = handlers[key];
    if (!handler) {
      throw new Error(`Unexpected fetch call: ${key}`);
    }
    return await handler(init);
  });
}

afterEach(() => {
  vi.useRealTimers();
});

describe('Milestone 2 UI: Managed Devices, Device Groups CRUD, Pending Routing, and Role Isolation', () => {
  it('supports admin Managed Devices search, group/status filter, manual move/unassign, explicit suggestion apply, and confirmed revoke', async () => {
    let devicesState = sampleDevices.map((d) => ({ ...d }));
    const revokedCalls: Array<{ url: string; body: unknown }> = [];
    const groupPutCalls: Array<{ url: string; body: unknown }> = [];

    const fetchMock = createRouterFetch({
      'GET /api/me': () =>
        jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-dev-1'
        } satisfies UserProfile),
      'GET /api/dashboard': () => jsonResponse(sampleM2Dashboard),
      'GET /api/device-groups': () => jsonResponse(sampleGroups),
      'GET /api/devices': () => jsonResponse(devicesState),
      'PUT /api/devices/DEV-HEX-0002/group': (init) => {
        const body = JSON.parse(String(init?.body));
        groupPutCalls.push({ url: '/api/devices/DEV-HEX-0002/group', body });
        devicesState = devicesState.map((d) =>
          d.deviceId === 'DEV-HEX-0002' ? { ...d, groupId: body.groupId } : d
        );
        return emptyResponse(204);
      },
      'POST /api/devices/DEV-HEX-0001/revoke': (init) => {
        const body = JSON.parse(String(init?.body));
        revokedCalls.push({ url: '/api/devices/DEV-HEX-0001/revoke', body });
        devicesState = devicesState.filter((d) => d.deviceId !== 'DEV-HEX-0001');
        return emptyResponse(204);
      }
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    // Sessions show resolved group name on workspace
    expect(wrapper.find('[data-testid="session-group-S-M2-1"]').text()).toContain('Site East');

    // Navigate to Managed Devices
    await wrapper.find('[data-testid="nav-section-devices"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="devices-view"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="device-row-DEV-HEX-0001"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="device-row-DEV-HEX-0002"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('2026-12-26T22:00:00Z');
    // Non-binding suggestion is visible on DEV-HEX-0002 without being auto-assigned
    expect(wrapper.find('[data-testid="device-suggestion-DEV-HEX-0002"]').text()).toContain('Site West');
    expect(wrapper.find('[data-testid="device-group-DEV-HEX-0002"]').text()).not.toContain('Site West');

    // Filter offline devices
    await wrapper.find('[data-testid="devices-status-filter"]').setValue('offline');
    expect(wrapper.find('[data-testid="device-row-DEV-HEX-0001"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="device-row-DEV-HEX-0002"]').exists()).toBe(true);

    // Explicit apply suggested group on DEV-HEX-0002
    await wrapper.find('[data-testid="device-apply-suggestion-DEV-HEX-0002"]').trigger('click');
    await flushPromises();
    expect(groupPutCalls[0]).toEqual({
      url: '/api/devices/DEV-HEX-0002/group',
      body: { groupId: 'grp-west' }
    });
    expect(wrapper.find('[data-testid="device-group-DEV-HEX-0002"]').text()).toContain('Site West');

    // Manual unassign DEV-HEX-0002 back to null
    await wrapper.find('[data-testid="device-group-select-DEV-HEX-0002"]').setValue('');
    await wrapper.find('[data-testid="device-save-group-DEV-HEX-0002"]').trigger('click');
    await flushPromises();
    expect(groupPutCalls[1]).toEqual({
      url: '/api/devices/DEV-HEX-0002/group',
      body: { groupId: null }
    });

    // Clear filter and revoke DEV-HEX-0001 via confirmation dialog with re-approval warning
    await wrapper.find('[data-testid="devices-clear-filters"]').trigger('click');
    await wrapper.find('[data-testid="device-revoke-btn-DEV-HEX-0001"]').trigger('click');
    await flushPromises();

    const revokeDialog = document.body.querySelector('[data-testid="revoke-device-dialog"]');
    expect(revokeDialog).not.toBeNull();
    expect(document.body.querySelector('[data-testid="revoke-device-warning"]')).not.toBeNull();

    const confirmBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="revoke-device-confirm-btn"]');
    expect(confirmBtn?.disabled).toBe(true);

    const confirmCheckbox = document.body.querySelector<HTMLInputElement>('[data-testid="revoke-device-checkbox"] input');
    confirmCheckbox!.click();
    await flushPromises();
    expect(confirmBtn?.disabled).toBe(false);

    confirmBtn!.click();
    await flushPromises();
    expect(revokedCalls).toEqual([
      { url: '/api/devices/DEV-HEX-0001/revoke', body: { confirm: true } }
    ]);
    expect(wrapper.find('[data-testid="device-row-DEV-HEX-0001"]').exists()).toBe(false);

    wrapper.unmount();
  });

  it('supports admin Device Groups CRUD with multiline CIDR + comma-preserving AD DNs and 409 nonempty delete confirmation', async () => {
    let groupsState = sampleGroups.map((g) => ({ ...g }));
    let deleteAttempts = 0;
    let lastCreatedPayload: unknown = null;

    const fetchMock = createRouterFetch({
      'GET /api/me': () =>
        jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'board',
          csrfToken: 'csrf-grp-1'
        } satisfies UserProfile),
      'GET /api/dashboard': () => jsonResponse(sampleM2Dashboard),
      'GET /api/device-groups': () => jsonResponse(groupsState),
      'POST /api/device-groups': (init) => {
        const body = JSON.parse(String(init?.body));
        lastCreatedPayload = body;
        const created: DeviceGroup = { id: 'grp-north', ...body };
        groupsState = [...groupsState, created];
        return jsonResponse(created, 200);
      },
      'PUT /api/device-groups/grp-east': (init) => {
        const body = JSON.parse(String(init?.body));
        const updated: DeviceGroup = { id: 'grp-east', ...body };
        groupsState = groupsState.map((g) => (g.id === 'grp-east' ? updated : g));
        return jsonResponse(updated, 200);
      },
      'DELETE /api/device-groups/grp-north': () => {
        deleteAttempts += 1;
        if (deleteAttempts === 1) {
          return emptyResponse(409);
        }
        groupsState = groupsState.filter((g) => g.id !== 'grp-north');
        return emptyResponse(204);
      }
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    // Navigate to Groups from Layout B (board)
    await wrapper.find('[data-testid="nav-section-groups"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="groups-view"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="group-card-grp-east"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="group-dns-grp-east"]').text()).toContain(
      'CN=East-Support,OU=Groups,DC=example,DC=test'
    );

    // Create a group with 2 multiline AD DNs containing commas
    await wrapper.find('[data-testid="groups-create-btn"]').trigger('click');
    await flushPromises();

    const nameInput = document.body.querySelector<HTMLInputElement>('[data-testid="group-name-input"]');
    const cidrsInput = document.body.querySelector<HTMLTextAreaElement>('[data-testid="group-cidrs-input"]');
    const dnsInput = document.body.querySelector<HTMLTextAreaElement>('[data-testid="group-dns-input"]');
    nameInput!.value = 'Site North';
    nameInput!.dispatchEvent(new Event('input'));
    cidrsInput!.value = '203.0.113.0/24\n192.0.2.128/25';
    cidrsInput!.dispatchEvent(new Event('input'));
    dnsInput!.value =
      'CN=North-Lead,OU=Groups,DC=example,DC=test\nCN=North-Eng,OU=Groups,DC=example,DC=test';
    dnsInput!.dispatchEvent(new Event('input'));
    await flushPromises();

    document.body.querySelector<HTMLButtonElement>('[data-testid="group-form-submit-btn"]')!.click();
    await flushPromises();

    expect(lastCreatedPayload).toEqual({
      name: 'Site North',
      cidrs: ['203.0.113.0/24', '192.0.2.128/25'],
      adGroupDns: [
        'CN=North-Lead,OU=Groups,DC=example,DC=test',
        'CN=North-Eng,OU=Groups,DC=example,DC=test'
      ]
    });
    expect(wrapper.find('[data-testid="group-card-grp-north"]').exists()).toBe(true);

    // Delete grp-north -> first gets 409 nonempty error in dialog, second succeeds with 204
    await wrapper.find('[data-testid="group-delete-btn-grp-north"]').trigger('click');
    await flushPromises();

    const delConfirm = document.body.querySelector<HTMLButtonElement>('[data-testid="delete-group-confirm-btn"]');
    delConfirm!.click();
    await flushPromises();
    expect(document.body.querySelector('[data-testid="delete-group-error"]')).not.toBeNull();

    delConfirm!.click();
    await flushPromises();
    expect(wrapper.find('[data-testid="group-card-grp-north"]').exists()).toBe(false);

    wrapper.unmount();
  });

  it('allows admin to explicitly route pending request without auto-applying IP suggestion or bypassing fingerprint gate', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-27T12:40:00Z'));

    let dashboardState: DashboardResponse = {
      ...sampleM2Dashboard,
      pending: sampleM2Dashboard.pending.map((p) => ({ ...p }))
    };
    const routeCalls: Array<{ groupId: string | null }> = [];
    let approveCalls = 0;

    const fetchMock = createRouterFetch({
      'GET /api/me': () =>
        jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-route-1'
        } satisfies UserProfile),
      'GET /api/dashboard': () => jsonResponse(dashboardState),
      'GET /api/device-groups': () => jsonResponse(sampleGroups),
      'PUT /api/approvals/RQ-M2-1/group': (init) => {
        const body = JSON.parse(String(init?.body));
        routeCalls.push(body);
        dashboardState = {
          ...dashboardState,
          pending: dashboardState.pending.map((p) =>
            p.requestId === 'RQ-M2-1' ? { ...p, groupId: body.groupId } : p
          )
        };
        return emptyResponse(204);
      },
      'POST /api/approvals/RQ-M2-1/approve': () => {
        approveCalls += 1;
        dashboardState = { ...dashboardState, pending: [] };
        return emptyResponse(204);
      }
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    await wrapper.find('[data-testid="review-approval-RQ-M2-1"]').trigger('click');
    await flushPromises();

    // Must NOT auto-select suggested group; must show current unassigned & suggested Site West
    const routeSelect = document.body.querySelector<HTMLSelectElement>('[data-testid="approval-route-select"]');
    expect(routeSelect?.value).toBe('');
    expect(document.body.querySelector('[data-testid="approval-suggested-group"]')?.textContent).toContain('Site West');

    // Explicit click on Apply suggestion routes to grp-west WITHOUT approving
    document.body.querySelector<HTMLButtonElement>('[data-testid="approval-apply-suggestion-btn"]')!.click();
    await flushPromises();
    expect(routeCalls).toEqual([{ groupId: 'grp-west' }]);
    expect(approveCalls).toBe(0);
    expect(document.body.querySelector('[data-testid="approval-current-group"]')?.textContent).toContain('Site West');

    // Fingerprint verification gate is still required before Approve
    const approveBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="approval-confirm-btn"]');
    expect(approveBtn?.disabled).toBe(true);

    wrapper.unmount();
  });

  it('hides admin actions and DN/CIDR fields from scoped lead/engineer/viewer and enforces admin-only force release', async () => {
    const redactedGroups: DeviceGroup[] = [
      { id: 'grp-east', name: 'Site East', cidrs: [], adGroupDns: [] }
    ];

    const fetchMock = createRouterFetch({
      'GET /api/me': () =>
        jsonResponse({
          username: 'alex.lead',
          role: 'lead',
          layout: 'table',
          csrfToken: 'csrf-lead-scope'
        } satisfies UserProfile),
      'GET /api/dashboard': () => jsonResponse(sampleM2Dashboard),
      'GET /api/device-groups': () => jsonResponse(redactedGroups),
      'GET /api/devices': () => jsonResponse([sampleDevices[0]])
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    // Scoped lead cannot force-release another engineer's session (jamie.eng)
    expect(wrapper.find('[data-testid="release-session-S-M2-1"]').exists()).toBe(false);

    // Approval dialog has NO admin routing controls for non-admin
    await wrapper.find('[data-testid="review-approval-RQ-M2-1"]').trigger('click');
    await flushPromises();
    expect(document.body.querySelector('[data-testid="approval-route-select"]')).toBeNull();
    expect(document.body.querySelector('[data-testid="approval-apply-suggestion-btn"]')).toBeNull();

    // Devices view has NO move/unassign/revoke controls for scoped lead
    await wrapper.find('[data-testid="nav-section-devices"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="device-group-select-DEV-HEX-0001"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="device-revoke-btn-DEV-HEX-0001"]').exists()).toBe(false);

    // Groups view has NO create/edit/delete buttons and NO DN/CIDR fields for scoped lead
    await wrapper.find('[data-testid="nav-section-groups"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="groups-create-btn"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="group-edit-btn-grp-east"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="group-delete-btn-grp-east"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="group-dns-grp-east"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="group-cidrs-grp-east"]').exists()).toBe(false);

    wrapper.unmount();
  });

  it('ignores stale devices/groups responses after logout and clears sensitive device/group state on 403', async () => {
    const slowDevices = deferred<Response>();
    const slowGroups = deferred<Response>();

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-stale-m2'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(
        jsonResponse({ managedCount: 0, onlineCount: 0, pending: [], sessions: [] })
      )
      .mockReturnValueOnce(slowDevices.promise)
      .mockReturnValueOnce(slowGroups.promise)
      .mockResolvedValueOnce(emptyResponse(204))
      // Second session: load devices -> 403 clears cached data
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'admin.two',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-stale-m2-b'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(
        jsonResponse({ managedCount: 1, onlineCount: 1, pending: [], sessions: [] })
      )
      .mockResolvedValueOnce(jsonResponse(sampleDevices))
      .mockResolvedValueOnce(emptyResponse(403));

    const store = createCentralStore(createApiClient(fetchMock));
    await store.restoreSession();

    const pDev = store.refreshDevices();
    const pGrp = store.refreshGroups();
    await store.signOut();

    slowDevices.resolve(jsonResponse(sampleDevices));
    slowGroups.resolve(jsonResponse(sampleGroups));
    expect(await pDev).toBe(false);
    expect(await pGrp).toBe(false);
    expect(store.devices.value).toEqual([]);
    expect(store.deviceGroups.value).toEqual([]);

    // Sign in second session, load devices, then receive 403 -> clears cached devices
    await store.signIn('admin.two', 'pass', 'local');
    await store.refreshDevices();
    expect(store.devices.value.length).toBe(2);

    await store.refreshDevices();
    expect(store.devices.value).toEqual([]);
    expect(store.devicesErrorKey.value).toBe('devicesErrorForbidden');
  });

  it('supports editing a group, bilingual EN/ZH on Devices/Groups, empty no-scope viewer state, and 401 clearing M2 state', async () => {
    let groupsState = sampleGroups.map((g) => ({ ...g }));
    let updatedBody: unknown = null;

    const fetchMock = createRouterFetch({
      'GET /api/me': () =>
        jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-edit-1'
        } satisfies UserProfile),
      'GET /api/dashboard': () => jsonResponse(sampleM2Dashboard),
      'GET /api/device-groups': () => jsonResponse(groupsState),
      'GET /api/devices': () => jsonResponse(sampleDevices),
      'PUT /api/device-groups/grp-east': (init) => {
        updatedBody = JSON.parse(String(init?.body));
        const updated: DeviceGroup = { id: 'grp-east', ...(updatedBody as Omit<DeviceGroup, 'id'>) };
        groupsState = groupsState.map((g) => (g.id === 'grp-east' ? updated : g));
        return jsonResponse(updated, 200);
      }
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    // Switch to Groups and edit grp-east
    await wrapper.find('[data-testid="nav-section-groups"]').trigger('click');
    await flushPromises();

    await wrapper.find('[data-testid="group-edit-btn-grp-east"]').trigger('click');
    await flushPromises();

    const nameInput = document.body.querySelector<HTMLInputElement>('[data-testid="group-name-input"]');
    nameInput!.value = 'Site East Renamed';
    nameInput!.dispatchEvent(new Event('input'));
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="group-form-submit-btn"]')!.click();
    await flushPromises();

    expect(updatedBody).toEqual({
      name: 'Site East Renamed',
      cidrs: ['192.0.2.0/24'],
      adGroupDns: ['CN=East-Support,OU=Groups,DC=example,DC=test']
    });
    expect(wrapper.find('[data-testid="group-card-grp-east"]').text()).toContain('Site East Renamed');

    // Toggle to Chinese locale and verify ZH copy on Groups & Devices
    await wrapper.find('[data-testid="toggle-lang-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('设备分组');

    await wrapper.find('[data-testid="nav-section-devices"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('受管设备');

    // Search + group filter on Devices
    await wrapper.find('[data-testid="devices-group-filter"]').setValue('grp-east');
    expect(wrapper.find('[data-testid="device-row-DEV-HEX-0001"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="device-row-DEV-HEX-0002"]').exists()).toBe(false);

    wrapper.unmount();

    // Verify viewer no-scope empty state and 401 clearing M2 state
    let devicesCalls = 0;
    const viewerFetch = createRouterFetch({
      'GET /api/me': () =>
        jsonResponse({
          username: 'viewer.empty',
          role: 'viewer',
          layout: 'table',
          csrfToken: 'csrf-v-empty'
        } satisfies UserProfile),
      'GET /api/dashboard': () =>
        jsonResponse({ managedCount: 0, onlineCount: 0, pending: [], sessions: [] }),
      'GET /api/device-groups': () => jsonResponse([]),
      'GET /api/devices': () => {
        devicesCalls += 1;
        return devicesCalls === 1 ? jsonResponse([]) : emptyResponse(401);
      }
    });

    const viewerWrapper = mount(App, {
      props: { apiClient: createApiClient(viewerFetch) }
    });
    await flushPromises();

    await viewerWrapper.find('[data-testid="nav-section-groups"]').trigger('click');
    await flushPromises();
    expect(viewerWrapper.find('[data-testid="groups-empty"]').exists()).toBe(true);
    expect(viewerWrapper.find('[data-testid="groups-create-btn"]').exists()).toBe(false);

    await viewerWrapper.find('[data-testid="nav-section-devices"]').trigger('click');
    await flushPromises();
    expect(viewerWrapper.find('[data-testid="devices-empty"]').exists()).toBe(true);

    // Refresh devices gets 401 -> transitions to login screen
    await viewerWrapper.find('[data-testid="devices-refresh-btn"]').trigger('click');
    await flushPromises();
    expect(viewerWrapper.find('[data-testid="login-view"]').exists()).toBe(true);
    viewerWrapper.unmount();
  });

  it('renders single-DOM responsive card table markup with localized EN/ZH data-label attributes on Devices and Sessions', async () => {
    const fetchMock = createRouterFetch({
      'GET /api/me': () =>
        jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-resp-1'
        } satisfies UserProfile),
      'GET /api/dashboard': () => jsonResponse(sampleM2Dashboard),
      'GET /api/device-groups': () => jsonResponse(sampleGroups),
      'GET /api/devices': () => jsonResponse(sampleDevices)
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    // Sessions table has responsive-cards class and localized EN data-labels
    const sessionsTable = wrapper.find('table.ds-table.responsive-cards');
    expect(sessionsTable.exists()).toBe(true);
    const sessionRow = wrapper.find('[data-testid="session-row"]');
    const sessionLabelsEn = sessionRow
      .findAll('td[data-label]')
      .map((td) => td.attributes('data-label'));
    expect(sessionLabelsEn).toEqual(['Group', 'Client', 'Owner', 'Connected (UTC)', 'Action']);

    // Navigate to Devices view and verify responsive-cards, localized EN data-labels, and unique testids
    await wrapper.find('[data-testid="nav-section-devices"]').trigger('click');
    await flushPromises();

    const devicesTable = wrapper.find('[data-testid="devices-view"] table.ds-table.responsive-cards');
    expect(devicesTable.exists()).toBe(true);
    const devRow = wrapper.find('[data-testid="device-row-DEV-HEX-0002"]');
    expect(devRow.find('td.cell-primary').exists()).toBe(true);
    expect(devRow.find('td.cell-actions').exists()).toBe(true);
    const devLabelsEn = devRow
      .findAll('td[data-label]')
      .map((td) => td.attributes('data-label'));
    expect(devLabelsEn).toEqual(['Status', 'Client', 'Group', 'Last seen (UTC)', 'Action']);
    expect(wrapper.findAll('[data-testid="device-revoke-btn-DEV-HEX-0002"]').length).toBe(1);

    // Toggle to Chinese -> data-label attributes update to ZH
    await wrapper.find('[data-testid="toggle-lang-btn"]').trigger('click');
    await flushPromises();
    const devLabelsZh = wrapper
      .find('[data-testid="device-row-DEV-HEX-0002"]')
      .findAll('td[data-label]')
      .map((td) => td.attributes('data-label'));
    expect(devLabelsZh).toEqual(['状态', '客户端版本', '所属分组', '最近在线 (UTC)', '操作']);

    wrapper.unmount();
  });
});
