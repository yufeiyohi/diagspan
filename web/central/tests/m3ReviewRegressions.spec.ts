import { describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import App from '../src/App.vue';
import { createApiClient } from '../src/api/client';
import { createCentralStore } from '../src/state/useCentralStore';
import { resolveDeviceSessionId } from '../src/utils/format';
import type {
  ConnectivityCheckResult,
  DashboardResponse,
  DeviceGroup,
  DeviceSession,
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

const groups: DeviceGroup[] = [
  { id: 'grp-east', name: 'Site East', cidrs: [], adGroupDns: [] },
  { id: 'grp-west', name: 'Site West', cidrs: [], adGroupDns: [] }
];

const dashboard: DashboardResponse = {
  managedCount: 1,
  onlineCount: 1,
  pending: [],
  sessions: [
    {
      sessionId: 'S-REV-1',
      computerName: 'REV-HOST-01',
      remoteAddress: '192.0.2.41',
      clientVersion: '0.3.0',
      owner: 'robin.eng',
      connectedAtUtc: '2026-12-27T15:00:00Z',
      groupId: 'grp-east'
    }
  ]
};

function makeDiag(overrides: Partial<SessionDiagnosticsDto> = {}): SessionDiagnosticsDto {
  return {
    sessionId: 'S-REV-1',
    computerName: 'REV-HOST-01',
    remoteAddress: '192.0.2.41',
    clientVersion: '0.3.0',
    connectedAtUtc: '2026-12-27T15:00:00Z',
    groupId: 'grp-east',
    owner: 'robin.eng',
    isOwner: true,
    generation: 1,
    canEdit: true,
    canRefresh: true,
    canCheck: true,
    scopes: ['identity', 'systemInfo', 'network', 'events', 'refresh', 'connectivity'],
    probeAliases: ['portal'],
    overview: {
      windowsVersion: 'Windows 11 Enterprise',
      windowsBuild: '26100.2033',
      osArchitecture: 'X64',
      uptimeSeconds: 3600,
      collectedAtUtc: '2026-12-27T15:05:00Z',
      summary: {
        cpuPercent: 25,
        memoryTotalBytes: 17179869184,
        memoryAvailableBytes: 8589934592,
        systemDriveTotalBytes: 256060514304,
        systemDriveFreeBytes: 128030257152,
        processCount: 100,
        serviceCount: 150,
        runningServiceCount: 90,
        adapterCount: 1,
        upAdapterCount: 1,
        systemErrorCount: 0,
        applicationErrorCount: 0
      }
    },
    details: {
      domainName: 'example.test',
      lastBootTime: '2026-12-27T14:00:00Z',
      systemInfo: null,
      network: null,
      events: [],
      eventsTruncated: false
    },
    work: {
      ticket: 'INC-100',
      notes: 'Initial note',
      revision: 1,
      updatedAtUtc: '2026-12-27T15:01:00Z',
      updatedBy: 'robin.eng'
    },
    ...overrides
  };
}

describe('M3 review regressions: draft base revision, generation/group/409 clearing, and concurrency guards', () => {
  it('retains dirty draft original revision across Reload cache / Refresh live so N+1 is never silently overwritten, and clears success notice on new input', async () => {
    let diagGetCount = 0;
    const putPayloads: Array<{ revision: number; ticket: string; notes: string }> = [];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'robin.eng',
          role: 'engineer',
          layout: 'table',
          csrfToken: 'csrf-rev'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(dashboard);
      }
      if (method === 'GET' && url === '/api/device-groups') {
        return jsonResponse(groups);
      }
      if (method === 'GET' && url === '/api/sessions/S-REV-1/diagnostics') {
        diagGetCount += 1;
        if (diagGetCount === 1) {
          return jsonResponse(makeDiag());
        }
        // Another tab saved revision 2!
        return jsonResponse(
          makeDiag({
            work: {
              ticket: 'INC-OTHER-TAB',
              notes: 'Saved in other tab',
              revision: 2,
              updatedAtUtc: '2026-12-27T15:06:00Z',
              updatedBy: 'robin.eng'
            }
          })
        );
      }
      if (method === 'PUT' && url === '/api/sessions/S-REV-1/diagnostics/work') {
        const body = JSON.parse(String(init?.body));
        putPayloads.push({
          revision: body.revision,
          ticket: body.ticket,
          notes: body.notes
        });
        if (body.revision === 1) {
          return emptyResponse(409);
        }
        return jsonResponse({
          ticket: body.ticket,
          notes: body.notes,
          revision: body.revision + 1,
          updatedAtUtc: '2026-12-27T15:08:00Z',
          updatedBy: 'robin.eng'
        } satisfies SessionWork);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    await wrapper.find('[data-testid="inspect-session-S-REV-1"]').trigger('click');
    await flushPromises();

    // Edit ticket at revision 1 -> dirty draft
    const ticketInput = wrapper.find<HTMLInputElement>('[data-testid="diag-work-ticket-input"]');
    await ticketInput.setValue('INC-MY-DIRTY-DRAFT');

    // Click Reload cache -> server returns revision 2 from another tab
    await wrapper.find('[data-testid="diag-reload-cache-btn"]').trigger('click');
    await flushPromises();

    // Dirty draft must remain intact in input
    expect(ticketInput.element.value).toBe('INC-MY-DIRTY-DRAFT');

    // Click Save work -> MUST send original base revision 1 (NOT 2!), causing 409 conflict
    await wrapper.find('[data-testid="diag-work-save-btn"]').trigger('click');
    await flushPromises();

    expect(putPayloads[0]).toMatchObject({ revision: 1, ticket: 'INC-MY-DIRTY-DRAFT' });
    expect(wrapper.find('[data-testid="diag-work-error"]').exists()).toBe(true);
    expect(ticketInput.element.value).toBe('INC-MY-DIRTY-DRAFT');

    // Explicit Reload latest discards dirty draft and loads revision 2 from server
    await wrapper.find('[data-testid="diag-work-reload-btn"]').trigger('click');
    await flushPromises();
    expect(ticketInput.element.value).toBe('INC-OTHER-TAB');

    // Save at revision 2 -> succeeds, notice shown; typing again clears success notice
    await ticketInput.setValue('INC-FINAL');
    await wrapper.find('[data-testid="diag-work-save-btn"]').trigger('click');
    await flushPromises();
    expect(putPayloads[1]).toMatchObject({ revision: 2, ticket: 'INC-FINAL' });
    expect(wrapper.find('[data-testid="diag-work-notice"]').exists()).toBe(true);

    await ticketInput.setValue('INC-NEXT-EDIT');
    await flushPromises();
    expect(wrapper.find('[data-testid="diag-work-notice"]').exists()).toBe(false);

    wrapper.unmount();
  });

  it('clears old results and draft on generation or group switch, stops stale in-flight PUT/check from mutating new context, and clears fields on 409 offline refresh', async () => {
    const slowWorkPut = deferred<Response>();
    const slowCheck = deferred<Response>();
    let getDiagCalls = 0;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'robin.eng',
          role: 'engineer',
          layout: 'table',
          csrfToken: 'csrf-ctx'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(dashboard);
      }
      if (method === 'GET' && url === '/api/device-groups') {
        return jsonResponse(groups);
      }
      if (method === 'GET' && url === '/api/sessions/S-REV-1/diagnostics') {
        getDiagCalls += 1;
        if (getDiagCalls === 1) return jsonResponse(makeDiag({ generation: 1, groupId: 'grp-east' }));
        // Group switched to grp-west (or new generation)
        return jsonResponse(
          makeDiag({
            generation: 1,
            groupId: 'grp-west',
            work: {
              ticket: 'INC-NEW-GROUP',
              notes: 'New group context',
              revision: 5,
              updatedAtUtc: '2026-12-27T15:10:00Z',
              updatedBy: 'robin.eng'
            }
          })
        );
      }
      if (method === 'POST' && url === '/api/sessions/S-REV-1/diagnostics/connectivity') {
        return slowCheck.promise;
      }
      if (method === 'PUT' && url === '/api/sessions/S-REV-1/diagnostics/work') {
        return slowWorkPut.promise;
      }
      if (method === 'POST' && url === '/api/sessions/S-REV-1/diagnostics/refresh') {
        return emptyResponse(409);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    await wrapper.find('[data-testid="inspect-session-S-REV-1"]').trigger('click');
    await flushPromises();

    // Start an in-flight connectivity check AND dirty draft + in-flight PUT /work under grp-east
    await wrapper.find('[data-testid="diag-tab-network"]').trigger('click');
    await wrapper.find('[data-testid="diag-run-check-btn"]').trigger('click');

    const ticketInput = wrapper.find<HTMLInputElement>('[data-testid="diag-work-ticket-input"]');
    await ticketInput.setValue('INC-OLD-GROUP-DRAFT');
    await wrapper.find('[data-testid="diag-work-save-btn"]').trigger('click');

    // Reload cache -> group switches to grp-west -> clears old draft & blocks stale in-flight PUT/check
    await wrapper.find('[data-testid="diag-reload-cache-btn"]').trigger('click');
    await flushPromises();

    expect(ticketInput.element.value).toBe('INC-NEW-GROUP');

    // Now stale in-flight check and PUT from old group resolve -> MUST NOT pollute new context!
    slowCheck.resolve(
      jsonResponse({
        alias: 'portal',
        method: 'tcp',
        success: true,
        latencyMs: 99,
        errorCode: null,
        checkedAtUtc: '2026-12-27T15:09:00Z'
      } satisfies ConnectivityCheckResult)
    );
    slowWorkPut.resolve(
      jsonResponse({
        ticket: 'INC-STALE-OVERWRITE',
        notes: 'Stale write',
        revision: 2,
        updatedAtUtc: '2026-12-27T15:09:00Z',
        updatedBy: 'robin.eng'
      } satisfies SessionWork)
    );
    await flushPromises();

    expect(ticketInput.element.value).toBe('INC-NEW-GROUP');
    expect(wrapper.find('[data-testid="diag-connectivity-results"]').exists()).toBe(false);

    // Trigger live refresh -> 409 offline/stale conflict -> clears old diagnostic fields & shows 409 error
    await wrapper.find('[data-testid="diag-refresh-live-btn"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="diag-error"]').exists()).toBe(true);
    expect(wrapper.text()).not.toContain('Windows 11 Enterprise');
    expect(wrapper.find('[data-testid="diag-work-card"]').exists()).toBe(false);

    wrapper.unmount();
  });

  it('prevents overlapping reload/live refresh requests and never leaves stuck spinners', async () => {
    const slowLiveRefresh = deferred<Response>();
    let diagGetCount = 0;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'robin.eng',
          role: 'engineer',
          layout: 'table',
          csrfToken: 'csrf-spin'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(dashboard);
      }
      if (method === 'GET' && url === '/api/device-groups') {
        return jsonResponse(groups);
      }
      if (method === 'GET' && url === '/api/sessions/S-REV-1/diagnostics') {
        diagGetCount += 1;
        return jsonResponse(makeDiag());
      }
      if (method === 'POST' && url === '/api/sessions/S-REV-1/diagnostics/refresh') {
        return slowLiveRefresh.promise;
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const store = createCentralStore(createApiClient(fetchMock));
    await store.restoreSession();
    await store.openDiagnostics('S-REV-1');
    expect(diagGetCount).toBe(1);

    // Start live refresh (hangs) -> overlapping reloadDiagnosticsCache MUST be blocked (returns false, no 2nd GET)
    const pRefresh = store.refreshLiveDiagnostics();
    expect(store.diagnosticsRefreshing.value).toBe(true);

    const overlapResult = await store.reloadDiagnosticsCache();
    expect(overlapResult).toBe(false);
    expect(diagGetCount).toBe(1);
    expect(store.diagnosticsLoading.value).toBe(false);

    // Resolve live refresh -> spinner clears cleanly (no stuck diagnosticsRefreshing!)
    slowLiveRefresh.resolve(jsonResponse(makeDiag({ generation: 2 })));
    expect(await pRefresh).toBe(true);
    expect(store.diagnosticsRefreshing.value).toBe(false);
    expect(store.diagnosticsLoading.value).toBe(false);
  });

  it('uses explicit online device.sessionId even when stale dashboard has other sessions, while rejecting contradictory deviceId, duplicates, offline, and name/IP guessing', () => {
    const staleSessions: DeviceSession[] = [
      {
        sessionId: 'S-OTHER-99',
        computerName: 'SAME-NAME-HOST',
        remoteAddress: '192.0.2.50',
        clientVersion: '0.3.0',
        owner: null,
        connectedAtUtc: '2026-12-27T15:00:00Z',
        groupId: 'grp-east'
      }
    ];

    const onlineWithAuthoritativeId: ManagedDevice = {
      deviceId: 'DEV-AUTH-1',
      computerName: 'NEW-ONLINE-HOST',
      lastIp: '192.0.2.80',
      clientVersion: '0.3.0',
      lastSeenAtUtc: '2026-12-27T15:10:00Z',
      online: true,
      groupId: 'grp-east',
      suggestedGroupId: null,
      sessionId: 'S-FRESH-1'
    };

    // Stale dashboard is non-empty and lacks S-FRESH-1 -> explicit online sessionId MUST still resolve!
    expect(resolveDeviceSessionId(onlineWithAuthoritativeId, staleSessions)).toBe('S-FRESH-1');

    // Contradictory deviceId on matching session -> reject
    const contradictorySessions: DeviceSession[] = [
      {
        ...staleSessions[0],
        sessionId: 'S-FRESH-1',
        deviceId: 'DEV-DIFFERENT-9'
      }
    ];
    expect(resolveDeviceSessionId(onlineWithAuthoritativeId, contradictorySessions)).toBeNull();

    // Ambiguous duplicate sessionId in sessions -> reject
    const duplicateSessions: DeviceSession[] = [
      { ...staleSessions[0], sessionId: 'S-FRESH-1' },
      { ...staleSessions[0], sessionId: 'S-FRESH-1' }
    ];
    expect(resolveDeviceSessionId(onlineWithAuthoritativeId, duplicateSessions)).toBeNull();

    // Ambiguous duplicate sessionId across two online devices -> reject
    const duplicateDevices: ManagedDevice[] = [
      onlineWithAuthoritativeId,
      { ...onlineWithAuthoritativeId, deviceId: 'DEV-AUTH-2' }
    ];
    expect(
      resolveDeviceSessionId(onlineWithAuthoritativeId, staleSessions, duplicateDevices)
    ).toBeNull();

    // Offline device with sessionId -> always hidden
    expect(
      resolveDeviceSessionId({ ...onlineWithAuthoritativeId, online: false }, staleSessions)
    ).toBeNull();

    // No explicit sessionId even when computerName & IP match staleSessions[0] -> never guess!
    const nameIpOnlyDevice: ManagedDevice = {
      deviceId: 'DEV-NAME-IP-ONLY',
      computerName: 'SAME-NAME-HOST',
      lastIp: '192.0.2.50',
      clientVersion: '0.3.0',
      lastSeenAtUtc: '2026-12-27T15:10:00Z',
      online: true,
      groupId: 'grp-east',
      suggestedGroupId: null
    };
    expect(resolveDeviceSessionId(nameIpOnlyDevice, staleSessions)).toBeNull();
  });
});
