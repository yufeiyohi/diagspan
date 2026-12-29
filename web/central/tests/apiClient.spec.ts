import { describe, expect, it, vi } from 'vitest';
import { createApiClient, resolveLayoutForAccount } from '../src/api/client';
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

describe('resolveLayoutForAccount', () => {
  it('defaults to table for admin, lead, viewer and board for engineer when no saved layout', () => {
    expect(resolveLayoutForAccount('admin', null)).toBe('table');
    expect(resolveLayoutForAccount('lead', null)).toBe('table');
    expect(resolveLayoutForAccount('viewer', null)).toBe('table');
    expect(resolveLayoutForAccount('engineer', null)).toBe('board');
  });

  it('always honors saved personal layout over role default', () => {
    expect(resolveLayoutForAccount('admin', 'board')).toBe('board');
    expect(resolveLayoutForAccount('lead', 'board')).toBe('board');
    expect(resolveLayoutForAccount('viewer', 'board')).toBe('board');
    expect(resolveLayoutForAccount('engineer', 'table')).toBe('table');
  });
});

describe('DiagSpanApiClient contract', () => {
  it('restores session via GET /api/me and returns null on 401 without using localStorage', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(emptyResponse(401))
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'alex',
          role: 'lead',
          layout: 'table',
          csrfToken: 'csrf-me-token'
        } satisfies UserProfile)
      );

    const api = createApiClient(fetchMock);
    expect(await api.getMe()).toBeNull();
    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      '/api/me',
      expect.objectContaining({
        method: 'GET',
        credentials: 'same-origin'
      })
    );

    const profile = await api.getMe();
    expect(profile).toEqual({
      username: 'alex',
      role: 'lead',
      layout: 'table',
      csrfToken: 'csrf-me-token'
    });
    expect(window.localStorage.length).toBe(0);
  });

  it('POST /api/login sends application/json, X-DiagSpan: 1, no X-CSRF-Token, and no role', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValueOnce(
      jsonResponse({
        username: 'robin',
        role: 'engineer',
        layout: 'board',
        csrfToken: 'csrf-login-token'
      } satisfies UserProfile)
    );

    const api = createApiClient(fetchMock);
    const profile = await api.login({
      username: 'robin',
      password: 'test-password-only',
      provider: 'ldap'
    });

    expect(profile.role).toBe('engineer');
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/login');
    expect(init?.method).toBe('POST');
    expect(init?.credentials).toBe('same-origin');

    const headers = new Headers(init?.headers);
    expect(headers.get('Content-Type')).toBe('application/json');
    expect(headers.get('X-DiagSpan')).toBe('1');
    expect(headers.has('X-CSRF-Token')).toBe(false);

    const parsedBody = JSON.parse(String(init?.body));
    expect(parsedBody).toEqual({
      username: 'robin',
      password: 'test-password-only',
      provider: 'ldap'
    });
    expect('role' in parsedBody).toBe(false);
    expect(window.localStorage.length).toBe(0);
  });

  it('sends X-DiagSpan: 1 and X-CSRF-Token from /api/me on layout, logout, approvals, and session actions', async () => {
    const dashboard: DashboardResponse = {
      managedCount: 12,
      onlineCount: 3,
      pending: [],
      sessions: []
    };

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'admin1',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-secret-999'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse({ layout: 'board' }))
      .mockResolvedValueOnce(jsonResponse(dashboard))
      .mockResolvedValueOnce(emptyResponse(204))
      .mockResolvedValueOnce(emptyResponse(204))
      .mockResolvedValueOnce(emptyResponse(204))
      .mockResolvedValueOnce(emptyResponse(204))
      .mockResolvedValueOnce(emptyResponse(204));

    const api = createApiClient(fetchMock);
    await api.getMe();

    const updated = await api.updateLayout('board');
    expect(updated).toEqual({ layout: 'board' });
    expect(await api.getDashboard()).toEqual(dashboard);
    await api.approveRequest('req/01');
    await api.rejectRequest('req 02');
    await api.claimSession('sess/10');
    await api.releaseSession('sess 11');
    await api.logout();

    const unsafeCalls = [
      { idx: 1, url: '/api/me/layout', method: 'PUT', body: '{"layout":"board"}' },
      { idx: 3, url: '/api/approvals/req%2F01/approve', method: 'POST', body: '{}' },
      { idx: 4, url: '/api/approvals/req%2002/reject', method: 'POST', body: '{}' },
      { idx: 5, url: '/api/sessions/sess%2F10/claim', method: 'POST', body: '{}' },
      { idx: 6, url: '/api/sessions/sess%2011/release', method: 'POST', body: '{}' },
      { idx: 7, url: '/api/logout', method: 'POST', body: '{}' }
    ];

    for (const check of unsafeCalls) {
      const [url, init] = fetchMock.mock.calls[check.idx];
      expect(url).toBe(check.url);
      expect(init?.method).toBe(check.method);
      expect(init?.body).toBe(check.body);
      const headers = new Headers(init?.headers);
      expect(headers.get('Content-Type')).toBe('application/json');
      expect(headers.get('X-DiagSpan')).toBe('1');
      expect(headers.get('X-CSRF-Token')).toBe('csrf-secret-999');
    }
  });

  it('classifies 401, 403, 409, and network failures cleanly as ApiError', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'eng1',
          role: 'engineer',
          layout: 'board',
          csrfToken: 'tok-1'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(emptyResponse(403))
      .mockResolvedValueOnce(emptyResponse(409))
      .mockRejectedValueOnce(new TypeError('Failed to fetch'));

    const api = createApiClient(fetchMock);
    await api.getMe();

    await expect(api.approveRequest('RQ-1')).rejects.toMatchObject({
      status: 403,
      code: 'forbidden'
    });
    await expect(api.claimSession('S-1')).rejects.toMatchObject({
      status: 409,
      code: 'conflict'
    });
    await expect(api.getDashboard()).rejects.toMatchObject({
      code: 'network'
    });
  });
});
