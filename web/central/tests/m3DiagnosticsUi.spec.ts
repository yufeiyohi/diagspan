import { describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import App from '../src/App.vue';
import { createApiClient } from '../src/api/client';
import type {
  ConnectivityCheckResult,
  DashboardResponse,
  DeviceGroup,
  ManagedDevice,
  SessionDiagnosticsDto,
  SessionWork,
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
  { id: 'grp-east', name: 'Site East', cidrs: [], adGroupDns: [] }
];

const sampleDashboard: DashboardResponse = {
  managedCount: 2,
  onlineCount: 2,
  pending: [],
  sessions: [
    {
      sessionId: 'S-LIVE-1',
      computerName: 'EAST-PC-01',
      remoteAddress: '192.0.2.11',
      clientVersion: '0.3.0',
      owner: null,
      connectedAtUtc: '2026-12-27T14:00:00Z',
      groupId: 'grp-east'
    },
    {
      sessionId: 'S-LIVE-2',
      computerName: 'EAST-LT-02',
      remoteAddress: '192.0.2.22',
      clientVersion: '0.3.0',
      owner: 'robin.eng',
      connectedAtUtc: '2026-12-27T14:05:00Z',
      groupId: 'grp-east'
    }
  ]
};

function makeDiagnosticsDto(
  overrides: Partial<SessionDiagnosticsDto> = {}
): SessionDiagnosticsDto {
  return {
    sessionId: 'S-LIVE-1',
    computerName: 'EAST-PC-01',
    remoteAddress: '192.0.2.11',
    clientVersion: '0.3.0',
    connectedAtUtc: '2026-12-27T14:00:00Z',
    groupId: 'grp-east',
    owner: null,
    isOwner: false,
    generation: 1,
    canEdit: false,
    canRefresh: false,
    canCheck: false,
    scopes: ['identity', 'systemInfo', 'network', 'events', 'refresh', 'connectivity'],
    probeAliases: ['portal', 'directory'],
    overview: {
      windowsVersion: 'Windows 11 Enterprise',
      windowsBuild: '26100.2033',
      osArchitecture: 'X64',
      uptimeSeconds: 7265,
      collectedAtUtc: '2026-12-27T14:10:00Z',
      summary: {
        cpuPercent: 34.2,
        memoryTotalBytes: 17179869184,
        memoryAvailableBytes: 8589934592,
        systemDriveTotalBytes: 256060514304,
        systemDriveFreeBytes: 128030257152,
        processCount: 120,
        serviceCount: 190,
        runningServiceCount: 105,
        adapterCount: 2,
        upAdapterCount: 1,
        systemErrorCount: 1,
        applicationErrorCount: 0
      }
    },
    details: {
      domainName: 'example.test',
      lastBootTime: '2026-12-27T12:00:00Z',
      eventsTruncated: true,
      events: [
        {
          logName: 'System',
          eventRecordId: 501,
          timeCreated: '2026-12-27T14:08:00Z',
          providerName: 'NetSvc',
          level: 'Error',
          eventId: 7001,
          message: 'Adapter reset <script>alert(1)</script>',
          taskCategory: 'Network'
        },
        {
          logName: 'Application',
          eventRecordId: 502,
          timeCreated: '2026-12-27T14:09:00Z',
          providerName: 'Updater',
          level: 'Warning',
          eventId: 2002,
          message: 'Deferred restart notice',
          taskCategory: null
        }
      ],
      systemInfo: {
        truncated: false,
        cpu: { usagePercent: 34.2, logicalProcessorCount: 8, perCoreUsagePercent: [30, 38] },
        memory: {
          totalBytes: 17179869184,
          availableBytes: 8589934592,
          committedBytes: 9000000000,
          pagesPerSec: 4.5
        },
        disks: [
          {
            driveLetter: 'C:',
            totalBytes: 256060514304,
            freeBytes: 128030257152,
            readBytesPerSec: 4096,
            writeBytesPerSec: 8192,
            avgDiskSecPerTransfer: 0.001
          }
        ],
        os: {
          installDate: '2025-05-01T00:00:00Z',
          lastBootTime: '2026-12-27T12:00:00Z',
          pendingReboot: true,
          recentHotfixes: [{ kbId: 'KB5044284', installedOn: '2026-11-10T00:00:00Z' }]
        },
        bugCheck: {
          lastBugCheckCode: null,
          lastBugCheckTime: null,
          dumpFilePresent: false
        },
        processes: [
          {
            pid: 1024,
            name: 'diaghost.exe',
            cpuPercent: 1.5,
            workingSetBytes: 67108864,
            startTime: '2026-12-27T12:05:00Z'
          }
        ],
        services: [
          {
            name: 'DiagSpanClient',
            displayName: 'DiagSpan Client',
            status: 'Running',
            startType: 'Automatic'
          }
        ]
      },
      network: {
        truncated: false,
        adapters: [
          {
            name: 'Ethernet0',
            interfaceIndex: 5,
            status: 'Up',
            linkSpeedMbps: 1000,
            macAddress: '00:00:5E:00:53:10',
            ipv4Address: '192.0.2.11',
            subnetMask: '255.255.255.0',
            defaultGateway: '192.0.2.1',
            dnsServers: ['192.0.2.53'],
            dhcpEnabled: true,
            mtu: 1500
          }
        ],
        adapterStatistics: [],
        routes: [],
        tcpConnections: [],
        listeners: [],
        firewallProfiles: [{ name: 'Domain', enabled: true, defaultInboundAction: 'Block' }],
        wifi: null
      }
    },
    work: {
      ticket: '',
      notes: '',
      revision: 0,
      updatedAtUtc: null,
      updatedBy: null
    },
    ...overrides
  };
}

describe('Milestone 3 Live Diagnostics UI across Table and Board layouts', () => {
  it('opens diagnostics from Table layout, enforces admin-must-claim gating, runs manual refresh/connectivity check, and preserves dirty work draft on 409', async () => {
    let diagState = makeDiagnosticsDto({
      owner: null,
      isOwner: false,
      canEdit: false,
      canRefresh: false,
      canCheck: false
    });
    let dashState: DashboardResponse = {
      ...sampleDashboard,
      sessions: sampleDashboard.sessions.map((s) => ({ ...s }))
    };
    let workPutAttempts = 0;
    const refreshCalls: unknown[] = [];
    const checkCalls: unknown[] = [];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-m3-ui'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(dashState);
      }
      if (method === 'GET' && url === '/api/device-groups') {
        return jsonResponse(sampleGroups);
      }
      if (method === 'GET' && url === '/api/sessions/S-LIVE-1/diagnostics') {
        return jsonResponse(diagState);
      }
      if (method === 'POST' && url === '/api/sessions/S-LIVE-1/claim') {
        dashState = {
          ...dashState,
          sessions: dashState.sessions.map((s) =>
            s.sessionId === 'S-LIVE-1' ? { ...s, owner: 'admin.one' } : s
          )
        };
        diagState = {
          ...diagState,
          owner: 'admin.one',
          isOwner: true,
          canEdit: true,
          canRefresh: true,
          canCheck: true
        };
        return emptyResponse(204);
      }
      if (method === 'POST' && url === '/api/sessions/S-LIVE-1/diagnostics/refresh') {
        refreshCalls.push(JSON.parse(String(init?.body)));
        diagState = {
          ...diagState,
          generation: 2,
          overview: {
            ...diagState.overview!,
            collectedAtUtc: '2026-12-27T14:15:00Z'
          }
        };
        return jsonResponse(diagState);
      }
      if (method === 'POST' && url === '/api/sessions/S-LIVE-1/diagnostics/connectivity') {
        const body = JSON.parse(String(init?.body));
        checkCalls.push(body);
        const result: ConnectivityCheckResult = {
          alias: body.alias,
          method: body.method,
          success: true,
          latencyMs: 19,
          errorCode: null,
          checkedAtUtc: '2026-12-27T14:16:00Z'
        };
        return jsonResponse(result);
      }
      if (method === 'PUT' && url === '/api/sessions/S-LIVE-1/diagnostics/work') {
        workPutAttempts += 1;
        if (workPutAttempts === 1) {
          return emptyResponse(409);
        }
        const body = JSON.parse(String(init?.body));
        const saved: SessionWork = {
          ticket: body.ticket,
          notes: body.notes,
          revision: body.revision + 1,
          updatedAtUtc: '2026-12-27T14:17:00Z',
          updatedBy: 'admin.one'
        };
        diagState = { ...diagState, work: saved };
        return jsonResponse(saved);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    // Open diagnostics from Table layout session row
    await wrapper.find('[data-testid="inspect-session-S-LIVE-1"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="diagnostics-view"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('Windows 11 Enterprise');
    expect(wrapper.text()).toContain('34.2%');

    // Never auto-runs live refresh or connectivity checks
    expect(refreshCalls.length).toBe(0);
    expect(checkCalls.length).toBe(0);

    // Even admin must claim before live refresh/check/edit are enabled
    expect(
      wrapper.find<HTMLButtonElement>('[data-testid="diag-refresh-live-btn"]').element.disabled
    ).toBe(true);
    expect(
      wrapper.find<HTMLButtonElement>('[data-testid="diag-work-save-btn"]').element.disabled
    ).toBe(true);

    // Claim directly inside diagnostics panel -> reloads passive cache & enables owner controls
    await wrapper.find('[data-testid="diag-claim-btn"]').trigger('click');
    await flushPromises();

    expect(
      wrapper.find<HTMLButtonElement>('[data-testid="diag-refresh-live-btn"]').element.disabled
    ).toBe(false);
    expect(
      wrapper.find<HTMLButtonElement>('[data-testid="diag-work-save-btn"]').element.disabled
    ).toBe(false);

    // Trigger manual live refresh
    await wrapper.find('[data-testid="diag-refresh-live-btn"]').trigger('click');
    await flushPromises();
    expect(refreshCalls).toEqual([{ generation: 1 }]);
    expect(wrapper.text()).toContain('2026-12-27T14:15:00Z');

    // Switch to Network tab -> select approved alias & tcp method -> run check
    await wrapper.find('[data-testid="diag-tab-network"]').trigger('click');
    await flushPromises();
    const aliasSelect = wrapper.find<HTMLSelectElement>('[data-testid="diag-probe-alias-select"]');
    expect(aliasSelect.exists()).toBe(true);
    await aliasSelect.setValue('directory');
    await wrapper.find('[data-testid="diag-probe-method-select"]').setValue('tcp');
    await wrapper.find('[data-testid="diag-run-check-btn"]').trigger('click');
    await flushPromises();

    expect(checkCalls).toEqual([{ generation: 2, alias: 'directory', method: 'tcp' }]);
    expect(wrapper.find('[data-testid="diag-connectivity-results"]').text()).toContain('19 ms');

    // Switch to Events tab -> truncated notice, level filter, and XSS-safe text rendering (no <script> execution/element)
    await wrapper.find('[data-testid="diag-tab-events"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="diag-events-truncated"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="diagnostics-view"] script').exists()).toBe(false);
    expect(wrapper.text()).toContain('Adapter reset <script>alert(1)</script>');

    await wrapper.find('[data-testid="diag-events-level-filter"]').setValue('Warning');
    expect(wrapper.text()).toContain('Deferred restart notice');
    expect(wrapper.text()).not.toContain('Adapter reset');

    // Work draft: 409 conflict preserves unsaved typed draft!
    const ticketInput = wrapper.find<HTMLInputElement>('[data-testid="diag-work-ticket-input"]');
    const notesInput = wrapper.find<HTMLTextAreaElement>('[data-testid="diag-work-notes-input"]');
    await ticketInput.setValue('INC-40900');
    await notesInput.setValue('Keep this unsaved note on conflict');
    await wrapper.find('[data-testid="diag-work-save-btn"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="diag-work-error"]').exists()).toBe(true);
    expect(ticketInput.element.value).toBe('INC-40900');
    expect(notesInput.element.value).toBe('Keep this unsaved note on conflict');

    // Retry save -> 200 succeeds
    await wrapper.find('[data-testid="diag-work-save-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="diag-work-error"]').exists()).toBe(false);
    expect(wrapper.text()).toContain('admin.one');

    // Ensure zero diagnostics data written to localStorage
    expect(window.localStorage.length).toBe(0);
    wrapper.unmount();
  });

  it('opens diagnostics from Board layout and from online Devices only via unambiguous sessionId, respects scope denials and EN/ZH switch', async () => {
    const devicesWithSession: ManagedDevice[] = [
      {
        deviceId: 'DEV-1',
        computerName: 'EAST-PC-01',
        lastIp: '192.0.2.11',
        clientVersion: '0.3.0',
        lastSeenAtUtc: '2026-12-27T14:10:00Z',
        online: true,
        groupId: 'grp-east',
        suggestedGroupId: null,
        sessionId: 'S-LIVE-1'
      },
      {
        deviceId: 'DEV-2',
        computerName: 'EAST-LT-02',
        lastIp: '192.0.2.22',
        clientVersion: '0.3.0',
        lastSeenAtUtc: '2026-12-27T14:10:00Z',
        online: true,
        groupId: 'grp-east',
        suggestedGroupId: null
      },
      {
        deviceId: 'DEV-3',
        computerName: 'OFFLINE-PC-03',
        lastIp: '192.0.2.33',
        clientVersion: '0.3.0',
        lastSeenAtUtc: '2026-12-26T10:00:00Z',
        online: false,
        groupId: 'grp-east',
        suggestedGroupId: null,
        sessionId: 'S-OLD-3'
      }
    ];

    const limitedDto = makeDiagnosticsDto({
      sessionId: 'S-LIVE-2',
      computerName: 'EAST-LT-02',
      owner: 'robin.eng',
      isOwner: true,
      canEdit: true,
      canRefresh: false,
      canCheck: false,
      scopes: ['identity'],
      probeAliases: [],
      details: {
        domainName: 'example.test',
        lastBootTime: null,
        systemInfo: null,
        network: null,
        events: null,
        eventsTruncated: false
      }
    });

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'robin.eng',
          role: 'engineer',
          layout: 'board',
          csrfToken: 'csrf-m3-b'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(sampleDashboard);
      }
      if (method === 'GET' && url === '/api/device-groups') {
        return jsonResponse(sampleGroups);
      }
      if (method === 'GET' && url === '/api/devices') {
        return jsonResponse(devicesWithSession);
      }
      if (method === 'GET' && url === '/api/sessions/S-LIVE-2/diagnostics') {
        return jsonResponse(limitedDto);
      }
      if (method === 'GET' && url === '/api/sessions/S-LIVE-1/diagnostics') {
        return jsonResponse(makeDiagnosticsDto());
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    // Board layout: open S-LIVE-2 from Mine lane
    expect(wrapper.find('[data-testid="layout-board"]').exists()).toBe(true);
    await wrapper.find('[data-testid="inspect-session-S-LIVE-2"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="diagnostics-view"]').exists()).toBe(true);
    // Scope not granted notices for Hardware, Network, Events
    await wrapper.find('[data-testid="diag-tab-hardware"]').trigger('click');
    expect(wrapper.find('[data-testid="diag-scope-denied-systemInfo"]').exists()).toBe(true);
    await wrapper.find('[data-testid="diag-tab-network"]').trigger('click');
    expect(wrapper.find('[data-testid="diag-scope-denied-network"]').exists()).toBe(true);
    await wrapper.find('[data-testid="diag-tab-events"]').trigger('click');
    expect(wrapper.find('[data-testid="diag-scope-denied-events"]').exists()).toBe(true);

    // Toggle Chinese language on Diagnostics panel
    await wrapper.find('[data-testid="toggle-lang-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('实时诊断');

    // Go to Managed Devices: DEV-1 (online + sessionId) has Inspect; DEV-2 (no sessionId) and DEV-3 (offline) do NOT!
    await wrapper.find('[data-testid="nav-section-devices"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="inspect-device-session-DEV-1"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="inspect-device-session-DEV-2"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="inspect-device-session-DEV-3"]').exists()).toBe(false);

    await wrapper.find('[data-testid="inspect-device-session-DEV-1"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="diagnostics-view"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('EAST-PC-01');

    wrapper.unmount();
  });

  it('ignores stale diagnostics responses when switching sessions or navigating away and clears data on 403/401', async () => {
    const slowSession1 = deferred<Response>();

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'viewer.one',
          role: 'viewer',
          layout: 'table',
          csrfToken: 'csrf-m3-stale'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(sampleDashboard);
      }
      if (method === 'GET' && url === '/api/device-groups') {
        return jsonResponse(sampleGroups);
      }
      if (method === 'GET' && url === '/api/sessions/S-LIVE-1/diagnostics') {
        return slowSession1.promise;
      }
      if (method === 'GET' && url === '/api/sessions/S-LIVE-2/diagnostics') {
        return jsonResponse(
          makeDiagnosticsDto({
            sessionId: 'S-LIVE-2',
            computerName: 'EAST-LT-02',
            owner: 'robin.eng'
          })
        );
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    // Open S-LIVE-1 (hangs), then go Back and open S-LIVE-2
    await wrapper.find('[data-testid="inspect-session-S-LIVE-1"]').trigger('click');
    await wrapper.find('[data-testid="diagnostics-back-btn"]').trigger('click');
    await wrapper.find('[data-testid="inspect-session-S-LIVE-2"]').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('EAST-LT-02');
    // Viewer sees passive reload cache enabled, no claim/release buttons
    expect(wrapper.find('[data-testid="diag-reload-cache-btn"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="diag-claim-btn"]').exists()).toBe(false);

    // Late S-LIVE-1 response arrives -> MUST NOT overwrite S-LIVE-2!
    slowSession1.resolve(
      jsonResponse(makeDiagnosticsDto({ sessionId: 'S-LIVE-1', computerName: 'STALE-HOST-01' }))
    );
    await flushPromises();

    expect(wrapper.text()).toContain('EAST-LT-02');
    expect(wrapper.text()).not.toContain('STALE-HOST-01');

    wrapper.unmount();
  });

  it('handles 429 busy, 504 timeout, 403 scope loss clearing stale diagnostics, and 401 auth loss cleanly', async () => {
    const ownedDto = makeDiagnosticsDto({
      owner: 'robin.eng',
      isOwner: true,
      canEdit: true,
      canRefresh: true,
      canCheck: true
    });

    let refreshAttempts = 0;
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'robin.eng',
          role: 'engineer',
          layout: 'table',
          csrfToken: 'csrf-m3-errs'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(sampleDashboard);
      }
      if (method === 'GET' && url === '/api/device-groups') {
        return jsonResponse(sampleGroups);
      }
      if (method === 'GET' && url === '/api/sessions/S-LIVE-1/diagnostics') {
        return jsonResponse(ownedDto);
      }
      if (method === 'POST' && url === '/api/sessions/S-LIVE-1/diagnostics/refresh') {
        refreshAttempts += 1;
        return emptyResponse(refreshAttempts === 1 ? 429 : 401);
      }
      if (method === 'POST' && url === '/api/sessions/S-LIVE-1/diagnostics/connectivity') {
        return emptyResponse(504);
      }
      if (method === 'PUT' && url === '/api/sessions/S-LIVE-1/diagnostics/work') {
        return emptyResponse(403);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    await wrapper.find('[data-testid="inspect-session-S-LIVE-1"]').trigger('click');
    await flushPromises();

    // 429 busy on live refresh shows friendly error while preserving current diagnostics
    await wrapper.find('[data-testid="diag-refresh-live-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="diag-error"]').text()).toContain('429');
    expect(wrapper.text()).toContain('Windows 11 Enterprise');

    // 504 timeout on connectivity check shows friendly timeout error
    await wrapper.find('[data-testid="diag-tab-network"]').trigger('click');
    await wrapper.find('[data-testid="diag-run-check-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="diag-connectivity-error"]').text()).toContain('504');

    // 403 on work save clears stale diagnostics data and shows top-level 403 error
    await wrapper.find('[data-testid="diag-work-ticket-input"]').setValue('INC-403');
    await wrapper.find('[data-testid="diag-work-save-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="diag-error"]').text()).toContain('403');
    expect(wrapper.text()).not.toContain('Windows 11 Enterprise');

    // Reload cache then trigger 401 on live refresh -> transitions to Login screen
    await wrapper.find('[data-testid="diag-reload-cache-btn"]').trigger('click');
    await flushPromises();
    await wrapper.find('[data-testid="diag-refresh-live-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="login-view"]').exists()).toBe(true);

    wrapper.unmount();
  });
});
