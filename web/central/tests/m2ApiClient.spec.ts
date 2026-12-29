import { describe, expect, it, vi } from 'vitest';
import { createApiClient } from '../src/api/client';
import { parseMultilineEntries } from '../src/utils/format';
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

function htmlProxyResponse(): Response {
  return new Response('<html><body>Proxy error</body></html>', {
    status: 200,
    headers: { 'Content-Type': 'text/html' }
  });
}

describe('parseMultilineEntries for CIDRs and AD DNs', () => {
  it('splits strictly by newlines and preserves commas inside LDAP DNs', () => {
    const input = [
      '  CN=Support-East,OU=Groups,DC=example,DC=test  ',
      '',
      'CN=Ops-Lead,OU=Security,DC=example,DC=test',
      '   '
    ].join('\n');

    expect(parseMultilineEntries(input)).toEqual([
      'CN=Support-East,OU=Groups,DC=example,DC=test',
      'CN=Ops-Lead,OU=Security,DC=example,DC=test'
    ]);
  });

  it('handles CRLF line endings cleanly', () => {
    expect(parseMultilineEntries('192.0.2.0/24\r\n198.51.100.0/24\r\n')).toEqual([
      '192.0.2.0/24',
      '198.51.100.0/24'
    ]);
  });
});

describe('Milestone 2 API client contract', () => {
  it('supports device groups GET, POST, PUT, DELETE with exact headers, encoding, and strict 204', async () => {
    const groupA: DeviceGroup = {
      id: 'grp/east 1',
      name: 'East Lab',
      cidrs: ['192.0.2.0/24'],
      adGroupDns: ['CN=East-Support,OU=Groups,DC=example,DC=test']
    };
    const groupB: DeviceGroup = {
      id: 'grp-west',
      name: 'West Lab',
      cidrs: ['198.51.100.0/24'],
      adGroupDns: ['CN=West-Support,OU=Groups,DC=example,DC=test']
    };

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-m2-1'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse([groupA]))
      .mockResolvedValueOnce(jsonResponse(groupB))
      .mockResolvedValueOnce(jsonResponse({ ...groupA, name: 'East Lab Updated' }))
      .mockResolvedValueOnce(htmlProxyResponse())
      .mockResolvedValueOnce(emptyResponse(409))
      .mockResolvedValueOnce(emptyResponse(204));

    const api = createApiClient(fetchMock);
    await api.getMe();

    expect(await api.getDeviceGroups()).toEqual([groupA]);
    expect(fetchMock.mock.calls[1][0]).toBe('/api/device-groups');
    expect(fetchMock.mock.calls[1][1]?.method).toBe('GET');

    const created = await api.createDeviceGroup({
      name: groupB.name,
      cidrs: groupB.cidrs,
      adGroupDns: groupB.adGroupDns
    });
    expect(created).toEqual(groupB);
    {
      const [url, init] = fetchMock.mock.calls[2];
      expect(url).toBe('/api/device-groups');
      expect(init?.method).toBe('POST');
      const headers = new Headers(init?.headers);
      expect(headers.get('Content-Type')).toBe('application/json');
      expect(headers.get('X-DiagSpan')).toBe('1');
      expect(headers.get('X-CSRF-Token')).toBe('csrf-m2-1');
      expect(JSON.parse(String(init?.body))).toEqual({
        name: groupB.name,
        cidrs: groupB.cidrs,
        adGroupDns: groupB.adGroupDns
      });
    }

    const updated = await api.updateDeviceGroup('grp/east 1', {
      name: 'East Lab Updated',
      cidrs: groupA.cidrs,
      adGroupDns: groupA.adGroupDns
    });
    expect(updated.name).toBe('East Lab Updated');
    expect(fetchMock.mock.calls[3][0]).toBe('/api/device-groups/grp%2Feast%201');
    expect(fetchMock.mock.calls[3][1]?.method).toBe('PUT');

    // DELETE rejects 200 HTML proxy response
    await expect(api.deleteDeviceGroup('grp/east 1')).rejects.toMatchObject({
      code: 'invalid_response',
      status: 200
    });
    // DELETE maps 409 nonempty conflict
    await expect(api.deleteDeviceGroup('grp/east 1')).rejects.toMatchObject({
      code: 'conflict',
      status: 409
    });
    // DELETE accepts 204 and sends JSON {} + unsafe headers
    await expect(api.deleteDeviceGroup('grp/east 1')).resolves.toBeUndefined();
    {
      const [url, init] = fetchMock.mock.calls[6];
      expect(url).toBe('/api/device-groups/grp%2Feast%201');
      expect(init?.method).toBe('DELETE');
      expect(init?.body).toBe('{}');
      const headers = new Headers(init?.headers);
      expect(headers.get('Content-Type')).toBe('application/json');
      expect(headers.get('X-DiagSpan')).toBe('1');
      expect(headers.get('X-CSRF-Token')).toBe('csrf-m2-1');
    }
  });

  it('supports GET /api/devices, device/approval group routing, device revoke, and M2 dashboard group fields', async () => {
    const devices: ManagedDevice[] = [
      {
        deviceId: '4F98A30CA5CC4122',
        computerName: 'LAB-NODE-01',
        lastIp: '192.0.2.15',
        clientVersion: '0.3.0',
        lastSeenAtUtc: '2026-12-27T11:30:00Z',
        online: false,
        groupId: null,
        suggestedGroupId: 'grp-east'
      }
    ];
    const dashboard: DashboardResponse = {
      managedCount: 1,
      onlineCount: 1,
      pending: [
        {
          requestId: 'RQ/01',
          remoteAddress: '192.0.2.99',
          clientVersion: '0.3.0',
          fingerprint: 'AABBCCDD11223344',
          expiresAtUtc: '2026-12-27T12:45:00Z',
          groupId: 'grp-east',
          suggestedGroupId: 'grp-west'
        }
      ],
      sessions: [
        {
          sessionId: 'S-1',
          computerName: 'LAB-NODE-02',
          remoteAddress: '192.0.2.20',
          clientVersion: '0.3.0',
          owner: null,
          connectedAtUtc: '2026-12-27T12:00:00Z',
          groupId: 'grp-east'
        }
      ]
    };

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-m2-2'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(devices))
      .mockResolvedValueOnce(jsonResponse(dashboard))
      .mockResolvedValueOnce(emptyResponse(204))
      .mockResolvedValueOnce(emptyResponse(204))
      .mockResolvedValueOnce(htmlProxyResponse())
      .mockResolvedValueOnce(emptyResponse(204));

    const api = createApiClient(fetchMock);
    await api.getMe();

    expect(await api.getDevices()).toEqual(devices);
    expect(await api.getDashboard()).toEqual(dashboard);

    await api.setDeviceGroup('dev/01', 'grp-east');
    {
      const [url, init] = fetchMock.mock.calls[3];
      expect(url).toBe('/api/devices/dev%2F01/group');
      expect(init?.method).toBe('PUT');
      expect(init?.body).toBe('{"groupId":"grp-east"}');
      const headers = new Headers(init?.headers);
      expect(headers.get('Content-Type')).toBe('application/json');
      expect(headers.get('X-DiagSpan')).toBe('1');
      expect(headers.get('X-CSRF-Token')).toBe('csrf-m2-2');
    }

    await api.setApprovalGroup('RQ/01', null);
    {
      const [url, init] = fetchMock.mock.calls[4];
      expect(url).toBe('/api/approvals/RQ%2F01/group');
      expect(init?.method).toBe('PUT');
      expect(init?.body).toBe('{"groupId":null}');
    }

    // Revoke rejects 200 HTML, accepts 204 with { confirm: true }
    await expect(api.revokeDevice('dev/01')).rejects.toMatchObject({
      code: 'invalid_response',
      status: 200
    });
    await expect(api.revokeDevice('dev/01')).resolves.toBeUndefined();
    {
      const [url, init] = fetchMock.mock.calls[6];
      expect(url).toBe('/api/devices/dev%2F01/revoke');
      expect(init?.method).toBe('POST');
      expect(init?.body).toBe('{"confirm":true}');
      const headers = new Headers(init?.headers);
      expect(headers.get('X-DiagSpan')).toBe('1');
      expect(headers.get('X-CSRF-Token')).toBe('csrf-m2-2');
    }
  });
});
