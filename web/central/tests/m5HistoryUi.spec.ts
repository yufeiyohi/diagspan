import { describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import App from '../src/App.vue';
import { createApiClient } from '../src/api/client';
import { createCentralStore } from '../src/state/useCentralStore';
import type {
  DashboardResponse,
  ManagedDevice,
  SessionDiagnosticsDto,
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

const sampleDashboard: DashboardResponse = {
  managedCount: 2,
  onlineCount: 1,
  pending: [],
  sessions: [
    {
      sessionId: 'sess-live-1',
      computerName: 'WS-LIVE-01',
      remoteAddress: '198.51.100.12',
      clientVersion: '0.3.0',
      owner: 'alex.eng',
      connectedAtUtc: '2026-12-27T22:00:00Z',
      groupId: 'grp-east',
      deviceId: 'dev-online-1'
    }
  ]
};

const sampleDevices: ManagedDevice[] = [
  {
    deviceId: 'dev-online-1',
    computerName: 'WS-LIVE-01',
    lastIp: '198.51.100.12',
    clientVersion: '0.3.0',
    lastSeenAtUtc: '2026-12-27T22:05:00Z',
    online: true,
    groupId: 'grp-east',
    suggestedGroupId: null,
    sessionId: 'sess-live-1'
  },
  {
    deviceId: 'dev-offline-2',
    computerName: 'WS-OFFLINE-02',
    lastIp: '198.51.100.88',
    clientVersion: '0.3.0',
    lastSeenAtUtc: '2026-12-26T18:00:00Z',
    online: false,
    groupId: 'grp-east',
    suggestedGroupId: null,
    sessionId: null
  }
];

function makeLiveDiagnostics(overrides: Partial<SessionDiagnosticsDto> = {}): SessionDiagnosticsDto {
  return {
    sessionId: 'sess-live-1',
    computerName: 'WS-LIVE-01',
    remoteAddress: '198.51.100.12',
    clientVersion: '0.3.0',
    connectedAtUtc: '2026-12-27T22:00:00Z',
    groupId: 'grp-east',
    owner: 'alex.eng',
    isOwner: true,
    generation: 3,
    canEdit: true,
    canRefresh: true,
    canCheck: true,
    scopes: ['identity', 'systemInfo', 'network', 'events', 'refresh'],
    probeAliases: ['dns-primary'],
    overview: {
      windowsVersion: 'Windows 11 Enterprise',
      windowsBuild: '26100',
      osArchitecture: 'x64',
      uptimeSeconds: 18000,
      collectedAtUtc: '2026-12-27T22:04:00Z',
      summary: {
        cpuPercent: 18.4,
        memoryTotalBytes: 16 * 1024 ** 3,
        memoryAvailableBytes: 9 * 1024 ** 3,
        systemDriveTotalBytes: 512 * 1024 ** 3,
        systemDriveFreeBytes: 220 * 1024 ** 3,
        processCount: 120,
        serviceCount: 220,
        runningServiceCount: 98,
        adapterCount: 2,
        upAdapterCount: 1,
        systemErrorCount: 0,
        applicationErrorCount: 1
      }
    },
    details: null,
    work: {
      ticket: 'INC-500',
      notes: 'Baseline cache ready.',
      revision: 1,
      updatedAtUtc: '2026-12-27T22:03:00Z',
      updatedBy: 'alex.eng'
    },
    ...overrides
  };
}

const snapRow1 = {
  id: 'snap-a',
  sessionId: 'sess-old-2',
  deviceId: 'dev-offline-2',
  computerName: 'WS-OFFLINE-02',
  groupId: 'grp-east',
  generation: 2,
  capturedAtUtc: '2026-12-26T17:30:00Z',
  reason: 'manual',
  ticket: 'INC-777',
  hasDetails: true
};

const snapRow2 = {
  id: 'snap-b',
  sessionId: 'sess-old-1',
  deviceId: 'dev-offline-2',
  computerName: 'WS-OFFLINE-02',
  groupId: 'grp-east',
  generation: 1,
  capturedAtUtc: '2026-12-25T15:00:00Z',
  reason: 'manual',
  ticket: 'INC-700',
  hasDetails: false
};

const snapRowOtherDevice = {
  id: 'snap-other',
  sessionId: 'sess-live-1',
  deviceId: 'dev-online-1',
  computerName: 'WS-LIVE-01',
  groupId: 'grp-east',
  generation: 3,
  capturedAtUtc: '2026-12-27T22:05:00Z',
  reason: 'manual',
  ticket: 'INC-500',
  hasDetails: true
};

function makeSnapshotDetail(row: typeof snapRow1, cpu: number, sysErrors: number, withDetails: boolean) {
  return {
    snapshot: row,
    overview: {
      windowsVersion: 'Windows 11 Enterprise',
      windowsBuild: '26100',
      osArchitecture: 'x64',
      uptimeSeconds: 36000,
      collectedAtUtc: row.capturedAtUtc,
      summary: {
        cpuPercent: cpu,
        memoryTotalBytes: 16 * 1024 ** 3,
        memoryAvailableBytes: 8 * 1024 ** 3,
        systemDriveTotalBytes: 512 * 1024 ** 3,
        systemDriveFreeBytes: 200 * 1024 ** 3,
        processCount: 115,
        serviceCount: 210,
        runningServiceCount: 92,
        adapterCount: 2,
        upAdapterCount: 1,
        systemErrorCount: sysErrors,
        applicationErrorCount: 0
      }
    },
    details: withDetails
      ? {
          domainName: 'corp.example.test',
          lastBootTime: '2026-12-26T07:30:00Z',
          systemInfo: {
            processes: [
              {
                pid: 800,
                name: 'worker.exe',
                cpuPercent: 3.5,
                workingSetBytes: 90 * 1024 ** 2,
                startTime: '2026-12-26T07:35:00Z'
              }
            ],
            services: [
              {
                name: 'Dnscache',
                displayName: 'DNS Client',
                status: 'Running',
                startType: 'Automatic'
              }
            ],
            cpu: { usagePercent: cpu, logicalProcessorCount: 8, perCoreUsagePercent: [cpu] },
            memory: {
              totalBytes: 16 * 1024 ** 3,
              availableBytes: 8 * 1024 ** 3,
              committedBytes: 9 * 1024 ** 3,
              pagesPerSec: 12
            },
            disks: [],
            os: null,
            bugCheck: null,
            truncated: false
          },
          network: {
            adapters: [
              {
                name: 'Ethernet0',
                interfaceIndex: 1,
                status: 'Up',
                linkSpeedMbps: 1000,
                macAddress: '00-11-22-33-44-55',
                ipv4Address: '198.51.100.88',
                subnetMask: '255.255.255.0',
                defaultGateway: '198.51.100.1',
                dnsServers: ['198.51.100.2'],
                dhcpEnabled: true,
                mtu: 1500
              }
            ],
            adapterStatistics: [],
            routes: [],
            tcpConnections: [],
            listeners: [],
            firewallProfiles: [],
            wifi: null,
            truncated: false
          },
          events: [
            {
              logName: 'System',
              eventRecordId: 501,
              timeCreated: '2026-12-26T17:20:00Z',
              providerName: 'Service Control Manager',
              level: 'Error',
              eventId: 7031,
              message: '<script>alert(1)</script> Service terminated unexpectedly',
              taskCategory: null
            }
          ],
          eventsTruncated: false
        }
      : null,
    work: {
      ticket: row.ticket,
      notes: `Immutable note for ${row.id}`,
      revision: 2,
      updatedAtUtc: row.capturedAtUtc,
      updatedBy: 'alex.eng'
    }
  };
}

describe('Milestone 5 History, Snapshot Save, Admin History & Audit UI', () => {
  it('never fetches /api/history on login, supports offline device history nav, filters, pagination, read-only detail (safe text), and same-device comparison in Board layout', async () => {
    const historyUrls: string[] = [];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'alex.eng',
          role: 'engineer',
          layout: 'board',
          csrfToken: 'csrf-hist-eng'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(sampleDashboard);
      }
      if (method === 'GET' && url === '/api/device-groups') {
        return jsonResponse([{ id: 'grp-east', name: 'Site East', cidrs: [], adGroupDns: [] }]);
      }
      if (method === 'GET' && url === '/api/devices') {
        return jsonResponse(sampleDevices);
      }
      if (method === 'GET' && url.startsWith('/api/history?')) {
        historyUrls.push(url);
        if (url.includes('offset=25')) {
          return jsonResponse({
            items: [snapRow2],
            totalCount: 26,
            offset: 25,
            limit: 25,
            nextOffset: null
          });
        }
        if (url.includes('deviceId=dev-offline-2')) {
          return jsonResponse({
            items: [snapRow1, snapRow2],
            totalCount: 26,
            offset: 0,
            limit: 25,
            nextOffset: 25
          });
        }
        return jsonResponse({
          items: [snapRow1, snapRow2, snapRowOtherDevice],
          totalCount: 3,
          offset: 0,
          limit: 25,
          nextOffset: null
        });
      }
      if (method === 'GET' && url === '/api/history/snap-a') {
        return jsonResponse(makeSnapshotDetail(snapRow1, 42.5, 4, true));
      }
      if (method === 'GET' && url === '/api/history/snap-b') {
        return jsonResponse(makeSnapshotDetail(snapRow2, 15.0, 1, false));
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    // No GET /api/history on login; non-admin sees History nav but NOT admin history/audit navs
    expect(historyUrls).toHaveLength(0);
    expect(wrapper.find('[data-testid="nav-section-history"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="nav-section-admin-history"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="nav-section-admin-audit"]').exists()).toBe(false);

    // Jump from OFFLINE device in Managed Devices directly into filtered History timeline
    await wrapper.find('[data-testid="nav-section-devices"]').trigger('click');
    await flushPromises();
    await wrapper.find('[data-testid="device-history-btn-dev-offline-2"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="history-view"]').exists()).toBe(true);
    expect(historyUrls[0]).toContain('deviceId=dev-offline-2');
    expect(wrapper.find('[data-testid="history-row-snap-a"]').exists()).toBe(true);

    // Pagination next page
    await wrapper.find('[data-testid="history-next-page"]').trigger('click');
    await flushPromises();
    expect(historyUrls[1]).toContain('offset=25');

    // Clear filters -> loads all 3 snapshots including another device
    await wrapper.find('[data-testid="history-clear-filters"]').trigger('click');
    await flushPromises();

    // Select snap-a for comparison -> snap-other (different device) checkbox MUST be disabled!
    await wrapper.find('[data-testid="history-compare-select-snap-a"]').setValue(true);
    await flushPromises();
    expect(
      wrapper.find<HTMLInputElement>('[data-testid="history-compare-select-snap-other"]').element
        .disabled
    ).toBe(true);

    // Select same-device snap-b -> Compare button enabled -> shows side-by-side summary
    await wrapper.find('[data-testid="history-compare-select-snap-b"]').setValue(true);
    await flushPromises();
    await wrapper.find('[data-testid="history-compare-btn"]').trigger('click');
    await flushPromises();

    const comparePanel = wrapper.find('[data-testid="history-compare-panel"]');
    expect(comparePanel.exists()).toBe(true);
    expect(comparePanel.text()).toContain('42.5%');
    expect(comparePanel.text()).toContain('15.0%');

    // View immutable detail for snap-a (with details + sanitized event text rendered safely, no script element)
    await wrapper.find('[data-testid="history-view-btn-snap-a"]').trigger('click');
    await flushPromises();

    const detailPanel = wrapper.find('[data-testid="history-detail-panel"]');
    expect(detailPanel.exists()).toBe(true);
    expect(detailPanel.text()).toContain('INC-777');
    expect(detailPanel.text()).toContain('Immutable note for snap-a');
    expect(detailPanel.find('script').exists()).toBe(false);
    expect(detailPanel.text()).toContain('<script>alert(1)</script>');

    // View overview-only detail for snap-b (details: null)
    await wrapper.find('[data-testid="history-view-btn-snap-b"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="history-details-unavailable"]').exists()).toBe(true);

    // Never persisted to localStorage
    expect(JSON.stringify(window.localStorage)).not.toContain('Immutable note for snap-a');

    wrapper.unmount();
  });

  it('supports explicit owner-only Save Snapshot with confirmation, handles 403/409 gracefully without wiping live diagnostics, and hides save for non-owner', async () => {
    let saveMode: 'ok' | 'forbidden' | 'conflict' = 'forbidden';
    let lastSaveBody: unknown = null;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'alex.eng',
          role: 'engineer',
          layout: 'table',
          csrfToken: 'csrf-save-snap'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(sampleDashboard);
      }
      if (method === 'GET' && url === '/api/device-groups') {
        return jsonResponse([{ id: 'grp-east', name: 'Site East', cidrs: [], adGroupDns: [] }]);
      }
      if (method === 'GET' && url === '/api/sessions/sess-live-1/diagnostics') {
        return jsonResponse(makeLiveDiagnostics());
      }
      if (method === 'POST' && url === '/api/sessions/sess-live-1/history') {
        lastSaveBody = JSON.parse(String(init?.body ?? '{}'));
        if (saveMode === 'forbidden') return emptyResponse(403);
        if (saveMode === 'conflict') return emptyResponse(409);
        return jsonResponse(
          {
            ...snapRowOtherDevice,
            id: 'snap-saved-99'
          },
          201
        );
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    // Open Live Diagnostics for owned session
    await wrapper.find('[data-testid="inspect-session-sess-live-1"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="diag-save-snapshot-btn"]').exists()).toBe(true);

    // Open explicit save dialog -> confirm button disabled until checkbox checked
    await wrapper.find('[data-testid="diag-save-snapshot-btn"]').trigger('click');
    await flushPromises();
    const confirmBtn = document.body.querySelector<HTMLButtonElement>(
      '[data-testid="save-snapshot-confirm-btn"]'
    );
    expect(confirmBtn?.disabled).toBe(true);

    const confirmBox = document.body.querySelector<HTMLInputElement>(
      '[data-testid="save-snapshot-confirm-checkbox"]'
    );
    confirmBox!.click();
    await flushPromises();
    expect(confirmBtn?.disabled).toBe(false);

    // Case 1: 403 (no Web canSave grant or history off) -> shows dialog error AND keeps live diagnostics intact!
    confirmBtn!.click();
    await flushPromises();
    expect(lastSaveBody).toEqual({ generation: 3, confirm: true });
    expect(document.body.querySelector('[data-testid="save-snapshot-error"]')).not.toBeNull();
    expect(wrapper.find('[data-testid="diagnostics-view"]').text()).toContain('WS-LIVE-01');

    // Case 2: 201 Created -> closes dialog & shows success notice
    saveMode = 'ok';
    confirmBtn!.click();
    await flushPromises();
    expect(document.body.querySelector('[data-testid="save-snapshot-dialog"]')).toBeNull();
    expect(wrapper.find('[data-testid="action-notice"]').exists()).toBe(true);

    wrapper.unmount();

    // Non-owner / viewer cannot save snapshot
    const viewerFetch = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'sam.viewer',
          role: 'viewer',
          layout: 'table',
          csrfToken: 'csrf-viewer'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') return jsonResponse(sampleDashboard);
      if (method === 'GET' && url === '/api/device-groups') return jsonResponse([]);
      if (method === 'GET' && url === '/api/sessions/sess-live-1/diagnostics') {
        return jsonResponse(
          makeLiveDiagnostics({
            isOwner: false,
            canEdit: false,
            canRefresh: false,
            canCheck: false
          })
        );
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });
    const viewerWrapper = mount(App, {
      props: { apiClient: createApiClient(viewerFetch) },
      attachTo: document.body
    });
    await flushPromises();
    await viewerWrapper.find('[data-testid="inspect-session-sess-live-1"]').trigger('click');
    await flushPromises();
    expect(viewerWrapper.find('[data-testid="diag-save-snapshot-btn"]').exists()).toBe(false);
    viewerWrapper.unmount();
  });

  it('supports admin history settings validation, per-user grant revert on PUT 500, confirmed cleanup, admin audit filters/pagination, and removes obsolete M5 MCP placeholders', async () => {
    let userPutShouldFail = true;
    let savedSettings: unknown = null;
    let cleanupCalled = false;
    const auditUrls: string[] = [];

    let adminHistoryState = {
      settings: {
        mode: 'off' as 'off' | 'latest' | 'timeline',
        overviewDays: 90,
        detailsDays: 30,
        auditDays: 180,
        mcpDays: 90,
        cleanupHourUtc: 19
      },
      users: [
        {
          userId: 'u-grant-1',
          username: 'alex.eng',
          provider: 'ldap',
          canView: false,
          canSave: false
        }
      ],
      usage: {
        snapshotCount: 8,
        snapshotBytes: 1024 * 256,
        auditCount: 42,
        lastCleanupAtUtc: null as string | null
      }
    };

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-adm-m5'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse({ managedCount: 0, onlineCount: 0, pending: [], sessions: [] });
      }
      if (method === 'GET' && url === '/api/admin/history') {
        return jsonResponse(adminHistoryState);
      }
      if (method === 'PUT' && url === '/api/admin/history/settings') {
        savedSettings = JSON.parse(String(init?.body ?? '{}'));
        adminHistoryState = {
          ...adminHistoryState,
          settings: savedSettings as typeof adminHistoryState.settings
        };
        return emptyResponse(204);
      }
      if (method === 'PUT' && url === '/api/admin/history/users/u-grant-1') {
        if (userPutShouldFail) return emptyResponse(500);
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          canView: boolean;
          canSave: boolean;
        };
        adminHistoryState = {
          ...adminHistoryState,
          users: [{ ...adminHistoryState.users[0], ...body }]
        };
        return emptyResponse(204);
      }
      if (method === 'POST' && url === '/api/admin/history/cleanup') {
        cleanupCalled = true;
        return jsonResponse({
          snapshotsDeleted: 2,
          detailsCleared: 4,
          auditsDeleted: 9,
          workDeleted: 1
        });
      }
      if (method === 'GET' && url.startsWith('/api/admin/audit')) {
        auditUrls.push(url);
        return jsonResponse({
          items: [
            {
              id: 'aud-10',
              atUtc: '2026-12-27T23:01:00Z',
              source: 'mcp',
              actor: 'alex.eng',
              action: 'mcp.history.read',
              target: 'snap-a',
              outcome: 'ok'
            }
          ],
          totalCount: 30,
          offset: url.includes('offset=25') ? 25 : 0,
          limit: 25,
          nextOffset: url.includes('offset=25') ? null : 25
        });
      }
      if (method === 'GET' && url === '/api/admin/mcp') {
        return jsonResponse({
          enabled: true,
          requestsPerMinute: 60,
          users: [
            {
              userId: 'u-grant-1',
              username: 'alex.eng',
              provider: 'ldap',
              enabled: true,
              allowHistory: false
            }
          ],
          tokens: [],
          calls: []
        });
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    // Admin History view
    await wrapper.find('[data-testid="nav-section-admin-history"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="admin-history-view"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="admin-history-usage"]').text()).toContain('256 KB');

    // Validation: detailsDays > overviewDays must block save
    await wrapper.find('[data-testid="admin-history-overview-days"]').setValue('20');
    await wrapper.find('[data-testid="admin-history-details-days"]').setValue('40');
    await flushPromises();
    expect(
      wrapper.find<HTMLButtonElement>('[data-testid="admin-history-save-settings-btn"]').element
        .disabled
    ).toBe(true);

    // Fix valid values and save
    await wrapper.find('[data-testid="admin-history-mode-select"]').setValue('timeline');
    await wrapper.find('[data-testid="admin-history-overview-days"]').setValue('120');
    await wrapper.find('[data-testid="admin-history-details-days"]').setValue('30');
    await wrapper.find('[data-testid="admin-history-save-settings-btn"]').trigger('click');
    await flushPromises();
    expect(savedSettings).toMatchObject({ mode: 'timeline', overviewDays: 120, detailsDays: 30 });

    // Per-user grant PUT 500 reverts checkbox visibly and shows error
    const viewCb = wrapper.find<HTMLInputElement>('[data-testid="admin-history-user-view-u-grant-1"]');
    await viewCb.setValue(true);
    await flushPromises();
    expect(viewCb.element.checked).toBe(false);
    expect(wrapper.find('[data-testid="action-error"]').exists()).toBe(true);

    // Succeed on retry
    userPutShouldFail = false;
    await viewCb.setValue(true);
    await flushPromises();
    expect(viewCb.element.checked).toBe(true);

    // Manual cleanup requires confirmation dialog
    await wrapper.find('[data-testid="admin-history-cleanup-btn"]').trigger('click');
    await flushPromises();
    const cleanupConfirmBtn = document.body.querySelector<HTMLButtonElement>(
      '[data-testid="admin-history-cleanup-confirm-btn"]'
    );
    expect(cleanupConfirmBtn?.disabled).toBe(true);
    document.body
      .querySelector<HTMLInputElement>('[data-testid="admin-history-cleanup-confirm-checkbox"]')!
      .click();
    await flushPromises();
    cleanupConfirmBtn!.click();
    await flushPromises();
    expect(cleanupCalled).toBe(true);
    expect(wrapper.find('[data-testid="admin-history-cleanup-result"]').text()).toContain('9');

    // Admin Audit log with filters and pagination
    await wrapper.find('[data-testid="nav-section-admin-audit"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="admin-audit-view"]').exists()).toBe(true);
    await wrapper.find('[data-testid="admin-audit-source-filter"]').setValue('mcp');
    await wrapper.find('[data-testid="admin-audit-action-filter"]').setValue('mcp.history');
    await wrapper.find('[data-testid="admin-audit-search-btn"]').trigger('click');
    await flushPromises();
    expect(auditUrls.some((u) => u.includes('source=mcp') && u.includes('action=mcp.history'))).toBe(
      true
    );

    await wrapper.find('[data-testid="admin-audit-next-page"]').trigger('click');
    await flushPromises();
    expect(auditUrls.some((u) => u.includes('offset=25'))).toBe(true);

    // Obsolete M5 placeholder copy removed from Admin MCP view
    await wrapper.find('[data-testid="nav-section-admin-mcp"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="admin-mcp-view"]').text()).not.toContain('(M5)');

    wrapper.unmount();
  });

  it('clears cached history on 403 (even for admin) and discards stale in-flight history/detail/audit responses after navigation or logout', async () => {
    const slowHistory = deferred<Response>();
    const slowDetail = deferred<Response>();
    const slowAudit = deferred<Response>();
    let historyCalls = 0;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-race-m5'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse({ managedCount: 0, onlineCount: 0, pending: [], sessions: [] });
      }
      if (method === 'GET' && url.startsWith('/api/history?')) {
        historyCalls += 1;
        if (historyCalls === 1) {
          return jsonResponse({
            items: [snapRow1],
            totalCount: 1,
            offset: 0,
            limit: 25,
            nextOffset: null
          });
        }
        if (historyCalls === 2) {
          return emptyResponse(403);
        }
        return slowHistory.promise;
      }
      if (method === 'GET' && url === '/api/history/snap-a') {
        return slowDetail.promise;
      }
      if (method === 'GET' && url.startsWith('/api/admin/audit')) {
        return slowAudit.promise;
      }
      if (method === 'POST' && url === '/api/logout') {
        return emptyResponse(204);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const store = createCentralStore(createApiClient(fetchMock));
    await store.restoreSession();
    await store.selectSection('history');
    expect(store.historyItems.value).toHaveLength(1);

    // Admin loses explicit Web history grant -> 403 clears cached history without losing auth
    await store.refreshHistory();
    expect(store.historyItems.value).toHaveLength(0);
    expect(store.historyErrorKey.value).toBe('historyErrorForbidden');
    expect(store.phase.value).toBe('authenticated');

    // Start slow history, detail, and audit fetches, then sign out
    const pHist = store.refreshHistory();
    const pDetail = store.openHistorySnapshot('snap-a');
    const pAudit = store.refreshAdminAudit();
    await store.signOut();

    slowHistory.resolve(
      jsonResponse({ items: [snapRow1], totalCount: 1, offset: 0, limit: 25, nextOffset: null })
    );
    slowDetail.resolve(jsonResponse(makeSnapshotDetail(snapRow1, 20, 0, true)));
    slowAudit.resolve(
      jsonResponse({
        items: [
          {
            id: 'aud-stale',
            atUtc: '2026-12-27T23:00:00Z',
            source: 'web',
            actor: 'admin.one',
            action: 'stale',
            target: null,
            outcome: 'ok'
          }
        ],
        totalCount: 1,
        offset: 0,
        limit: 25,
        nextOffset: null
      })
    );

    expect(await pHist).toBe(false);
    expect(await pDetail).toBe(false);
    expect(await pAudit).toBe(false);
    expect(store.historyItems.value).toHaveLength(0);
    expect(store.activeHistoryDetail.value).toBeNull();
    expect(store.adminAuditItems.value).toHaveLength(0);
  });
});
