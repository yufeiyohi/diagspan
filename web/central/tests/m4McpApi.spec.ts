import { describe, expect, it, vi } from 'vitest';
import { createApiClient } from '../src/api/client';
import type {
  McpAdminOverviewResponse,
  McpPersonalTokensResponse,
  McpTokenDto,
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

const sampleToken: McpTokenDto = {
  id: 'tok/01 99',
  name: 'IDE Assistant',
  userId: 'usr/opaque-01',
  username: 'robin.eng',
  provider: 'ldap',
  scopes: ['read', 'refresh'],
  createdAtUtc: '2026-12-27T20:00:00Z',
  expiresAtUtc: '2027-01-26T20:00:00Z',
  lastUsedAtUtc: '2026-12-27T21:15:00Z',
  revokedAtUtc: null
};

describe('Milestone 4 MCP API client contract', () => {
  it('handles personal GET/POST/revoke MCP token endpoints with exact headers, encoding, strict 201 and 204', async () => {
    const personal: McpPersonalTokensResponse = {
      enabled: true,
      userEnabled: true,
      allowHistory: false,
      tokens: [sampleToken]
    };

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'robin.eng',
          role: 'engineer',
          layout: 'board',
          csrfToken: 'csrf-m4-p1'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(personal, 200))
      .mockResolvedValueOnce(htmlProxyResponse())
      .mockResolvedValueOnce(
        jsonResponse({ token: sampleToken, secret: 'ds_mcp_synthetic_secret_once' }, 201)
      )
      .mockResolvedValueOnce(htmlProxyResponse())
      .mockResolvedValueOnce(emptyResponse(204));

    const api = createApiClient(fetchMock);
    await api.getMe();

    expect(await api.getMcpTokens()).toEqual(personal);
    expect(fetchMock.mock.calls[1][0]).toBe('/api/mcp/tokens');
    expect(fetchMock.mock.calls[1][1]?.method).toBe('GET');

    // POST /api/mcp/tokens rejects 200 HTML proxy response (must be 201)
    await expect(
      api.createMcpToken({ name: 'IDE Assistant', expiresInDays: 30, scopes: ['read'] })
    ).rejects.toMatchObject({ code: 'invalid_response', status: 200 });

    // POST /api/mcp/tokens succeeds on 201 and returns secret once
    const created = await api.createMcpToken({
      name: 'IDE Assistant',
      expiresInDays: 30,
      scopes: ['read', 'refresh']
    });
    expect(created).toEqual({
      token: sampleToken,
      secret: 'ds_mcp_synthetic_secret_once'
    });
    {
      const [url, init] = fetchMock.mock.calls[3];
      expect(url).toBe('/api/mcp/tokens');
      expect(init?.method).toBe('POST');
      const headers = new Headers(init?.headers);
      expect(headers.get('Content-Type')).toBe('application/json');
      expect(headers.get('X-DiagSpan')).toBe('1');
      expect(headers.get('X-CSRF-Token')).toBe('csrf-m4-p1');
      expect(JSON.parse(String(init?.body))).toEqual({
        name: 'IDE Assistant',
        expiresInDays: 30,
        scopes: ['read', 'refresh']
      });
    }

    // Revoke rejects 200 HTML, accepts 204 with {} and encoded id
    await expect(api.revokeMcpToken('tok/01 99')).rejects.toMatchObject({
      code: 'invalid_response',
      status: 200
    });
    await expect(api.revokeMcpToken('tok/01 99')).resolves.toBeUndefined();
    {
      const [url, init] = fetchMock.mock.calls[5];
      expect(url).toBe('/api/mcp/tokens/tok%2F01%2099/revoke');
      expect(init?.method).toBe('POST');
      expect(init?.body).toBe('{}');
      const headers = new Headers(init?.headers);
      expect(headers.get('Content-Type')).toBe('application/json');
      expect(headers.get('X-DiagSpan')).toBe('1');
      expect(headers.get('X-CSRF-Token')).toBe('csrf-m4-p1');
    }
  });

  it('handles admin GET /api/admin/mcp, PUT settings, PUT users/{userId}, and POST revoke with strict 204', async () => {
    const adminOverview: McpAdminOverviewResponse = {
      enabled: false,
      requestsPerMinute: 60,
      users: [
        {
          userId: 'usr/opaque-01',
          username: 'robin.eng',
          provider: 'ldap',
          enabled: true,
          allowHistory: false
        }
      ],
      tokens: [sampleToken],
      calls: [
        {
          atUtc: '2026-12-27T21:15:00Z',
          username: 'robin.eng',
          tokenId: 'tok/01 99',
          tool: 'list_sessions',
          outcome: 'ok'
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
          csrfToken: 'csrf-m4-a1'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(adminOverview, 200))
      .mockResolvedValueOnce(htmlProxyResponse())
      .mockResolvedValueOnce(emptyResponse(204))
      .mockResolvedValueOnce(emptyResponse(204))
      .mockResolvedValueOnce(emptyResponse(204));

    const api = createApiClient(fetchMock);
    await api.getMe();

    expect(await api.getAdminMcp()).toEqual(adminOverview);

    // PUT settings rejects 200 HTML, accepts 204
    await expect(
      api.updateAdminMcpSettings({ enabled: true, requestsPerMinute: 120 })
    ).rejects.toMatchObject({ code: 'invalid_response', status: 200 });

    await expect(
      api.updateAdminMcpSettings({ enabled: true, requestsPerMinute: 120 })
    ).resolves.toBeUndefined();
    {
      const [url, init] = fetchMock.mock.calls[3];
      expect(url).toBe('/api/admin/mcp/settings');
      expect(init?.method).toBe('PUT');
      expect(JSON.parse(String(init?.body))).toEqual({
        enabled: true,
        requestsPerMinute: 120
      });
      const headers = new Headers(init?.headers);
      expect(headers.get('X-DiagSpan')).toBe('1');
      expect(headers.get('X-CSRF-Token')).toBe('csrf-m4-a1');
    }

    await expect(
      api.updateAdminMcpUser('usr/opaque-01', { enabled: false, allowHistory: true })
    ).resolves.toBeUndefined();
    {
      const [url, init] = fetchMock.mock.calls[4];
      expect(url).toBe('/api/admin/mcp/users/usr%2Fopaque-01');
      expect(init?.method).toBe('PUT');
      expect(JSON.parse(String(init?.body))).toEqual({
        enabled: false,
        allowHistory: true
      });
    }

    await expect(api.revokeAdminMcpToken('tok/01 99')).resolves.toBeUndefined();
    {
      const [url, init] = fetchMock.mock.calls[5];
      expect(url).toBe('/api/admin/mcp/tokens/tok%2F01%2099/revoke');
      expect(init?.method).toBe('POST');
      expect(init?.body).toBe('{}');
    }
  });
});
