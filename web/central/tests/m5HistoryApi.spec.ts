import { describe, expect, it, vi } from 'vitest';
import { createApiClient } from '../src/api/client';
import { ApiError } from '../src/types/api';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' }
  });
}

function emptyResponse(status = 204): Response {
  return new Response(null, { status });
}

describe('M5 History & Audit API client contract', () => {
  it('encodes history query filters, sanitizes snapshot details, and enforces 201 on save', async () => {
    const calls: Array<{ url: string; method: string; headers: Headers; body?: string }> = [];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      calls.push({
        url,
        method,
        headers: new Headers(init?.headers),
        body: init?.body ? String(init.body) : undefined
      });

      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'alex.eng',
          role: 'engineer',
          layout: 'table',
          csrfToken: 'csrf-m5-api'
        });
      }
      if (method === 'GET' && url.startsWith('/api/history?')) {
        return jsonResponse({
          items: [
            {
              id: 'snap-1',
              sessionId: 'sess-1',
              deviceId: 'DEV/01',
              computerName: 'WS-HIST-01',
              groupId: 'grp-east',
              generation: 4,
              capturedAtUtc: '2026-12-27T23:10:00Z',
              reason: 'manual',
              ticket: 'INC-501',
              hasDetails: true
            }
          ],
          totalCount: 12,
          offset: 25,
          limit: 25,
          nextOffset: 50
        });
      }
      if (method === 'GET' && url === '/api/history/snap-1') {
        return jsonResponse({
          snapshot: {
            id: 'snap-1',
            sessionId: 'sess-1',
            deviceId: 'DEV/01',
            computerName: 'WS-HIST-01',
            groupId: 'grp-east',
            generation: 4,
            capturedAtUtc: '2026-12-27T23:10:00Z',
            reason: 'manual',
            ticket: 'INC-501',
            hasDetails: true
          },
          overview: {
            windowsVersion: 'Windows 11 Pro',
            windowsBuild: '26100',
            osArchitecture: 'x64',
            uptimeSeconds: 7200,
            collectedAtUtc: '2026-12-27T23:09:50Z',
            summary: {
              cpuPercent: 21.5,
              memoryTotalBytes: 16000000000,
              memoryAvailableBytes: 8000000000,
              systemDriveTotalBytes: 500000000000,
              systemDriveFreeBytes: 250000000000,
              processCount: 112,
              serviceCount: 210,
              runningServiceCount: 95,
              adapterCount: 2,
              upAdapterCount: 1,
              systemErrorCount: 1,
              applicationErrorCount: 0
            }
          },
          details: {
            domainName: 'corp.example.test',
            lastBootTime: '2026-12-27T21:09:50Z',
            systemInfo: {
              processes: [
                {
                  pid: 420,
                  name: 'diag.exe',
                  cpuPercent: 1.2,
                  workingSetBytes: 64000000,
                  startTime: '2026-12-27T21:10:00Z',
                  commandLine: '--should-be-stripped',
                  sanitizedArguments: '--also-stripped'
                }
              ],
              services: [],
              cpu: null,
              memory: null,
              disks: [],
              os: null,
              bugCheck: null,
              truncated: false
            },
            network: null,
            events: [
              {
                logName: 'System',
                eventRecordId: 99,
                timeCreated: '2026-12-27T23:00:00Z',
                providerName: 'Netlogon',
                level: 'Warning',
                eventId: 5719,
                message: 'Transient link reset',
                taskCategory: null
              }
            ],
            eventsTruncated: false,
            securityEvents: [{ eventId: 4624, message: 'Must never appear' }]
          },
          work: {
            ticket: 'INC-501',
            notes: 'Captured before patch reboot.',
            revision: 3,
            updatedAtUtc: '2026-12-27T23:09:00Z',
            updatedBy: 'alex.eng'
          }
        });
      }
      if (method === 'POST' && url === '/api/sessions/sess%2F1/history') {
        return jsonResponse(
          {
            id: 'snap-created',
            sessionId: 'sess/1',
            deviceId: 'DEV/01',
            computerName: 'WS-HIST-01',
            groupId: 'grp-east',
            generation: 5,
            capturedAtUtc: '2026-12-27T23:15:00Z',
            reason: 'manual',
            ticket: 'INC-501',
            hasDetails: true
          },
          201
        );
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const api = createApiClient(fetchMock);
    await api.getMe();

    const page = await api.getHistory({
      deviceId: 'DEV/01',
      sessionId: 'sess-1',
      ticket: 'INC-501',
      offset: 25,
      limit: 25
    });
    expect(page.totalCount).toBe(12);
    expect(page.nextOffset).toBe(50);
    expect(page.items[0].id).toBe('snap-1');
    expect(calls[1].url).toBe(
      '/api/history?deviceId=DEV%2F01&sessionId=sess-1&ticket=INC-501&offset=25&limit=25'
    );

    const detail = await api.getHistorySnapshot('snap-1');
    expect(detail.snapshot.id).toBe('snap-1');
    expect(detail.work.ticket).toBe('INC-501');
    // Whitelist sanitizer strips securityEvents and process arguments
    const rawDetails = detail.details as unknown as Record<string, unknown>;
    expect(rawDetails.securityEvents).toBeUndefined();
    const rawProc = detail.details?.systemInfo?.processes[0] as unknown as Record<string, unknown>;
    expect(rawProc.commandLine).toBeUndefined();
    expect(rawProc.sanitizedArguments).toBeUndefined();

    const saved = await api.saveSessionHistorySnapshot('sess/1', 5);
    expect(saved.id).toBe('snap-created');
    const saveCall = calls[3];
    expect(saveCall.headers.get('Content-Type')).toBe('application/json');
    expect(saveCall.headers.get('X-DiagSpan')).toBe('1');
    expect(saveCall.headers.get('X-CSRF-Token')).toBe('csrf-m5-api');
    expect(JSON.parse(saveCall.body ?? '{}')).toEqual({ generation: 5, confirm: true });

    // Reject 200 HTML reverse-proxy fallback on save snapshot (requires 201)
    const proxyHtmlApi = createApiClient(
      vi.fn<typeof fetch>(async () => new Response('<html>proxy</html>', { status: 200 }))
    );
    await expect(proxyHtmlApi.saveSessionHistorySnapshot('sess-1', 1)).rejects.toMatchObject({
      code: 'invalid_response'
    } satisfies Partial<ApiError>);
  });

  it('sends exact headers/payloads for admin history settings, user grants, cleanup, and audit pagination', async () => {
    const calls: Array<{ url: string; method: string; headers: Headers; body?: string }> = [];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      calls.push({
        url,
        method,
        headers: new Headers(init?.headers),
        body: init?.body ? String(init.body) : undefined
      });

      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-m5-adm'
        });
      }
      if (method === 'GET' && url === '/api/admin/history') {
        return jsonResponse({
          settings: {
            mode: 'timeline',
            overviewDays: 90,
            detailsDays: 30,
            auditDays: 180,
            mcpDays: 90,
            cleanupHourUtc: 19
          },
          users: [
            {
              userId: 'u/opaque/1',
              username: 'alex.eng',
              provider: 'ldap',
              canView: true,
              canSave: false
            }
          ],
          usage: {
            snapshotCount: 14,
            snapshotBytes: 524288,
            auditCount: 320,
            lastCleanupAtUtc: '2026-12-27T19:00:00Z'
          }
        });
      }
      if (method === 'PUT' && url === '/api/admin/history/settings') {
        return emptyResponse(204);
      }
      if (method === 'PUT' && url === '/api/admin/history/users/u%2Fopaque%2F1') {
        return emptyResponse(204);
      }
      if (method === 'POST' && url === '/api/admin/history/cleanup') {
        return jsonResponse({
          snapshotsDeleted: 3,
          detailsCleared: 5,
          auditsDeleted: 11,
          workDeleted: 2
        });
      }
      if (method === 'GET' && url.startsWith('/api/admin/audit?')) {
        return jsonResponse({
          items: [
            {
              id: 'aud-1',
              atUtc: '2026-12-27T23:00:00Z',
              source: 'web',
              actor: 'admin.one',
              action: 'history.settings.update',
              target: 'global',
              outcome: 'ok'
            }
          ],
          totalCount: 40,
          offset: 0,
          limit: 25,
          nextOffset: 25
        });
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const api = createApiClient(fetchMock);
    await api.getMe();

    const overview = await api.getAdminHistory();
    expect(overview.settings.mode).toBe('timeline');
    expect(overview.usage.snapshotBytes).toBe(524288);

    await api.updateAdminHistorySettings({
      mode: 'latest',
      overviewDays: 60,
      detailsDays: 14,
      auditDays: 90,
      mcpDays: 45,
      cleanupHourUtc: 4
    });
    expect(JSON.parse(calls[2].body ?? '{}')).toEqual({
      mode: 'latest',
      overviewDays: 60,
      detailsDays: 14,
      auditDays: 90,
      mcpDays: 45,
      cleanupHourUtc: 4
    });
    expect(calls[2].headers.get('X-CSRF-Token')).toBe('csrf-m5-adm');
    expect(calls[2].headers.get('X-DiagSpan')).toBe('1');

    await api.updateAdminHistoryUser('u/opaque/1', { canView: true, canSave: true });
    expect(calls[3].url).toBe('/api/admin/history/users/u%2Fopaque%2F1');
    expect(JSON.parse(calls[3].body ?? '{}')).toEqual({ canView: true, canSave: true });

    const cleanup = await api.runAdminHistoryCleanup();
    expect(cleanup).toEqual({
      snapshotsDeleted: 3,
      detailsCleared: 5,
      auditsDeleted: 11,
      workDeleted: 2
    });
    expect(JSON.parse(calls[4].body ?? '{}')).toEqual({ confirm: true });

    const audit = await api.getAdminAudit({
      source: 'web',
      action: 'history.settings',
      offset: 0,
      limit: 25
    });
    expect(calls[5].url).toBe(
      '/api/admin/audit?source=web&action=history.settings&offset=0&limit=25'
    );
    expect(audit.items[0].source).toBe('web');
    expect(audit.nextOffset).toBe(25);
  });
});
