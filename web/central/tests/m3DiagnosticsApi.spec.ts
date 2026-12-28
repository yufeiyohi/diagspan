import { describe, expect, it, vi } from 'vitest';
import { createApiClient } from '../src/api/client';
import type {
  ConnectivityCheckResult,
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

function htmlProxyResponse(): Response {
  return new Response('<html><body>Proxy error</body></html>', {
    status: 200,
    headers: { 'Content-Type': 'text/html' }
  });
}

function makeRawDiagnosticsPayload() {
  return {
    sessionId: 'sess/10',
    computerName: 'LAB-NODE-10',
    remoteAddress: '192.0.2.10',
    clientVersion: '0.3.0',
    connectedAtUtc: '2026-12-27T14:00:00Z',
    groupId: 'grp-east',
    owner: 'robin.eng',
    isOwner: true,
    generation: 3,
    canEdit: true,
    canRefresh: true,
    canCheck: true,
    scopes: ['identity', 'systemInfo', 'network', 'events', 'refresh', 'connectivity'],
    probeAliases: ['portal', 'directory'],
    overview: {
      windowsVersion: 'Windows 11 Enterprise',
      windowsBuild: '26100.2033',
      osArchitecture: 'X64',
      uptimeSeconds: 93780,
      collectedAtUtc: '2026-12-27T14:05:00Z',
      summary: {
        cpuPercent: 28.5,
        memoryTotalBytes: 17179869184,
        memoryAvailableBytes: 8589934592,
        systemDriveTotalBytes: 512110190592,
        systemDriveFreeBytes: 214748364800,
        processCount: 142,
        serviceCount: 210,
        runningServiceCount: 118,
        adapterCount: 2,
        upAdapterCount: 1,
        systemErrorCount: 1,
        applicationErrorCount: 2
      }
    },
    details: {
      domainName: 'example.test',
      lastBootTime: '2026-12-26T12:00:00Z',
      eventsTruncated: true,
      securityEvents: [{ logName: 'Security', eventId: 4624, message: 'SHOULD_BE_DROPPED' }],
      events: [
        {
          logName: 'Application',
          eventRecordId: 1001,
          timeCreated: '2026-12-27T13:55:00Z',
          providerName: 'AppHost',
          level: 'Error',
          eventId: 1000,
          message: 'Sanitized event message',
          taskCategory: 'Crash'
        }
      ],
      systemInfo: {
        truncated: false,
        cpu: { usagePercent: 28.5, logicalProcessorCount: 8, PerCoreUsagePercent: undefined, perCoreUsagePercent: [20, 35] },
        memory: {
          totalBytes: 17179869184,
          availableBytes: 8589934592,
          committedBytes: 9663676416,
          pagesPerSec: 12.4
        },
        disks: [
          {
            driveLetter: 'C:',
            totalBytes: 512110190592,
            freeBytes: 214748364800,
            readBytesPerSec: 102400,
            writeBytesPerSec: 51200,
            avgDiskSecPerTransfer: 0.002
          }
        ],
        os: {
          installDate: '2025-01-15T00:00:00Z',
          lastBootTime: '2026-12-26T12:00:00Z',
          pendingReboot: false,
          recentHotfixes: [{ kbId: 'KB5044284', installedOn: '2026-11-10T00:00:00Z' }]
        },
        bugCheck: {
          lastBugCheckCode: null,
          lastBugCheckTime: null,
          dumpFilePresent: false
        },
        processes: [
          {
            pid: 4200,
            name: 'worker.exe',
            cpuPercent: 5.2,
            workingSetBytes: 104857600,
            startTime: '2026-12-27T12:00:00Z',
            sanitizedArguments: '--should-never-surface'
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
            interfaceIndex: 12,
            status: 'Up',
            linkSpeedMbps: 1000,
            macAddress: '00:00:5E:00:53:01',
            ipv4Address: '192.0.2.10',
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
      ticket: 'INC-10042',
      notes: 'Checking memory trend',
      revision: 2,
      updatedAtUtc: '2026-12-27T14:02:00Z',
      updatedBy: 'robin.eng'
    }
  };
}

describe('Milestone 3 Diagnostics API client contract', () => {
  it('fetches, refreshes, checks connectivity, and updates work with exact URL encoding, headers, and sanitized projection', async () => {
    const rawDto = makeRawDiagnosticsPayload();
    const checkResult: ConnectivityCheckResult = {
      alias: 'portal',
      method: 'tcp',
      success: true,
      latencyMs: 14,
      errorCode: null,
      checkedAtUtc: '2026-12-27T14:06:00Z'
    };
    const updatedWork: SessionWork = {
      ticket: 'INC-10099',
      notes: 'Updated notes\nLine 2',
      revision: 3,
      updatedAtUtc: '2026-12-27T14:07:00Z',
      updatedBy: 'robin.eng'
    };

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'robin.eng',
          role: 'engineer',
          layout: 'board',
          csrfToken: 'csrf-m3-1'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(rawDto))
      .mockResolvedValueOnce(jsonResponse({ ...rawDto, generation: 4 }))
      .mockResolvedValueOnce(jsonResponse(checkResult))
      .mockResolvedValueOnce(jsonResponse(updatedWork));

    const api = createApiClient(fetchMock);
    await api.getMe();

    const dto: SessionDiagnosticsDto = await api.getSessionDiagnostics('sess/10');
    expect(fetchMock.mock.calls[1][0]).toBe('/api/sessions/sess%2F10/diagnostics');
    expect(fetchMock.mock.calls[1][1]?.method).toBe('GET');
    expect(dto.sessionId).toBe('sess/10');
    expect(dto.generation).toBe(3);
    expect(dto.probeAliases).toEqual(['portal', 'directory']);
    // Must drop SecurityEvents and process arguments from projection
    expect('securityEvents' in ((dto.details ?? {}) as unknown as Record<string, unknown>)).toBe(
      false
    );
    expect(
      'sanitizedArguments' in
        ((dto.details?.systemInfo?.processes?.[0] ?? {}) as unknown as Record<string, unknown>)
    ).toBe(false);

    // POST refresh
    const refreshed = await api.refreshSessionDiagnostics('sess/10', 3);
    expect(refreshed.generation).toBe(4);
    {
      const [url, init] = fetchMock.mock.calls[2];
      expect(url).toBe('/api/sessions/sess%2F10/diagnostics/refresh');
      expect(init?.method).toBe('POST');
      expect(init?.body).toBe('{"generation":3}');
      const headers = new Headers(init?.headers);
      expect(headers.get('Content-Type')).toBe('application/json');
      expect(headers.get('X-DiagSpan')).toBe('1');
      expect(headers.get('X-CSRF-Token')).toBe('csrf-m3-1');
    }

    // POST connectivity check
    const check = await api.runConnectivityCheck('sess/10', {
      generation: 4,
      alias: 'portal',
      method: 'tcp'
    });
    expect(check).toEqual(checkResult);
    {
      const [url, init] = fetchMock.mock.calls[3];
      expect(url).toBe('/api/sessions/sess%2F10/diagnostics/connectivity');
      expect(init?.method).toBe('POST');
      expect(init?.body).toBe('{"generation":4,"alias":"portal","method":"tcp"}');
      const headers = new Headers(init?.headers);
      expect(headers.get('X-DiagSpan')).toBe('1');
      expect(headers.get('X-CSRF-Token')).toBe('csrf-m3-1');
    }

    // PUT work
    const savedWork = await api.updateSessionWork('sess/10', {
      generation: 4,
      ticket: 'INC-10099',
      notes: 'Updated notes\nLine 2',
      revision: 2
    });
    expect(savedWork).toEqual(updatedWork);
    {
      const [url, init] = fetchMock.mock.calls[4];
      expect(url).toBe('/api/sessions/sess%2F10/diagnostics/work');
      expect(init?.method).toBe('PUT');
      expect(init?.body).toBe(
        JSON.stringify({
          generation: 4,
          ticket: 'INC-10099',
          notes: 'Updated notes\nLine 2',
          revision: 2
        })
      );
      const headers = new Headers(init?.headers);
      expect(headers.get('X-DiagSpan')).toBe('1');
      expect(headers.get('X-CSRF-Token')).toBe('csrf-m3-1');
    }
  });

  it('classifies 400, 403, 409, 429, 502, 504 and rejects 200 HTML proxy payloads on M3 endpoints', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'robin.eng',
          role: 'engineer',
          layout: 'table',
          csrfToken: 'csrf-m3-err'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(emptyResponse(400))
      .mockResolvedValueOnce(emptyResponse(403))
      .mockResolvedValueOnce(emptyResponse(409))
      .mockResolvedValueOnce(emptyResponse(429))
      .mockResolvedValueOnce(emptyResponse(504))
      .mockResolvedValueOnce(emptyResponse(502))
      .mockResolvedValueOnce(htmlProxyResponse());

    const api = createApiClient(fetchMock);
    await api.getMe();

    await expect(
      api.updateSessionWork('S-1', { generation: 1, ticket: 'bad', notes: '', revision: 0 })
    ).rejects.toMatchObject({ status: 400, code: 'bad_request' });
    await expect(api.getSessionDiagnostics('S-1')).rejects.toMatchObject({
      status: 403,
      code: 'forbidden'
    });
    await expect(api.refreshSessionDiagnostics('S-1', 1)).rejects.toMatchObject({
      status: 409,
      code: 'conflict'
    });
    await expect(api.refreshSessionDiagnostics('S-1', 1)).rejects.toMatchObject({
      status: 429,
      code: 'busy'
    });
    await expect(
      api.runConnectivityCheck('S-1', { generation: 1, alias: 'portal', method: 'dns' })
    ).rejects.toMatchObject({ status: 504, code: 'timeout' });
    await expect(
      api.runConnectivityCheck('S-1', { generation: 1, alias: 'portal', method: 'icmp' })
    ).rejects.toMatchObject({ status: 502, code: 'upstream_error' });
    await expect(api.getSessionDiagnostics('S-1')).rejects.toMatchObject({
      status: 200,
      code: 'invalid_response'
    });
  });
});
