import { afterEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils';
import { version } from '../package.json';
import App from '../src/App.vue';
import { createApiClient } from '../src/api/client';
import { unreleasedChanges } from '../src/releaseNotes';
import type { DashboardResponse, UserProfile } from '../src/types/api';

const EMPTY_DASHBOARD: DashboardResponse = { managedCount: 0, onlineCount: 0, pending: [], sessions: [] };
const PUBLISHED = ['0.3.1', '0.3.0', '0.2.0', '0.2.0-beta.2', '0.2.0-beta.1', '0.1.2', '0.1.1'];
const VIEW_IDS = { login: 'login-view', table: 'layout-table', board: 'layout-board' } as const;
const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
let activeWrapper: VueWrapper | null = null;

async function mountApp(mode: keyof typeof VIEW_IDS) {
  const fetchMock = vi.fn<typeof fetch>();
  if (mode === 'login') {
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 401 }));
  } else {
    fetchMock
      .mockResolvedValueOnce(
        json({ username: 'ops.user', role: 'engineer', layout: mode, csrfToken: 'csrf-rn' } satisfies UserProfile)
      )
      .mockResolvedValueOnce(json(EMPTY_DASHBOARD));
  }
  activeWrapper = mount(App, { props: { apiClient: createApiClient(fetchMock) } });
  await flushPromises();
  return { wrapper: activeWrapper, fetchMock };
}

async function openNotes(wrapper: VueWrapper, hint: RegExp) {
  const btn = wrapper.find('[data-testid="central-version"]');
  expect([btn.element?.tagName, btn.attributes('type')]).toEqual(['BUTTON', 'button']);
  expect(`${btn.attributes('aria-label') ?? ''} ${btn.attributes('title') ?? ''}`).toMatch(hint);
  await btn.trigger('click');
  await flushPromises();
  const dialog = document.querySelector('[data-testid="release-notes"]');
  expect(dialog).not.toBeNull();
  return dialog!;
}

async function closeNotes(fetchMock: unknown, expectedCalls: number) {
  const closeBtn = document.querySelector<HTMLElement>('[data-testid="close-release-notes"]');
  expect(closeBtn).not.toBeNull();
  closeBtn!.click();
  await flushPromises();
  expect(document.querySelector('[data-testid="release-notes"]')).toBeNull();
  expect(fetchMock).toHaveBeenCalledTimes(expectedCalls);
}

function assertV031(dialog: Element, expected: RegExp[], excludedFromV030: RegExp[]) {
  const v031 = dialog.querySelector<HTMLDetailsElement>('details[data-release-version="0.3.1"]');
  const v030 = dialog.querySelector<HTMLDetailsElement>('details[data-release-version="0.3.0"]');
  expect(v031).not.toBeNull();
  expect(v030).not.toBeNull();
  expect(v031!.querySelector('time[datetime]')?.getAttribute('datetime')).toBe('2026-12-29');
  for (const pattern of expected) {
    expect(v031!.textContent).toMatch(pattern);
  }
  for (const pattern of excludedFromV030) {
    expect(v030!.textContent).not.toMatch(pattern);
  }
}

function assertUnreleased(dialog: Element, locale: 'en' | 'zh', label: RegExp, historicalExcluded: RegExp) {
  const box = dialog.querySelector('[data-testid="unreleased-changes"]');
  const v030 = dialog.querySelector('details[data-release-version="0.3.0"]');
  expect(v030).not.toBeNull();
  expect(v030!.textContent).not.toMatch(historicalExcluded);
  if (unreleasedChanges.length === 0) {
    expect(box).toBeNull();
    return;
  }
  expect(box).not.toBeNull();
  expect([box!.closest('details[data-release-version]'), v030!.contains(box)]).toEqual([null, false]);
  expect(box!.textContent).toMatch(label);
  expect(box!.textContent).toContain(unreleasedChanges[0][locale]);
}

afterEach(() => { activeWrapper?.unmount(); activeWrapper = null; document.body.innerHTML = ''; });

describe('Central release notes modal', () => {
  it.each(['login', 'table', 'board'] as const)('opens and closes from %s without extra requests', async (mode) => {
    const { wrapper, fetchMock } = await mountApp(mode);
    expect(wrapper.find(`[data-testid="${VIEW_IDS[mode]}"]`).exists()).toBe(true);
    const calls = fetchMock.mock.calls.length;
    await openNotes(wrapper, /release notes/i);
    await closeNotes(fetchMock, calls);
  });

  it('lists dated releases newest-first, expands current version, expands Windows history, and separates unreleased', async () => {
    const { wrapper } = await mountApp('table');
    const dialog = await openNotes(wrapper, /release notes/i);
    const entries = [...dialog.querySelectorAll<HTMLDetailsElement>('details[data-release-version]')];
    const versions = entries.map((el) => el.dataset.releaseVersion ?? '');
    expect(new Set(versions).size).toBe(versions.length);
    expect(versions[0]).toBe('0.3.1');
    const order = PUBLISHED.map((v) => versions.indexOf(v));
    expect(order.every((idx, i) => idx >= 0 && (i === 0 || idx > order[i - 1]))).toBe(true);
    expect(entries.every((el) => !/^v/i.test(el.dataset.releaseVersion ?? '') && /^\d{4}-\d{2}-\d{2}/.test(el.querySelector('time[datetime]')?.getAttribute('datetime') ?? ''))).toBe(true);
    const current = dialog.querySelector<HTMLDetailsElement>(`details[data-release-version="${version}"]`);
    expect([current?.getAttribute('aria-current'), current?.open]).toEqual(['true', true]);
    expect(dialog.querySelectorAll('details[aria-current="true"]')).toHaveLength(1);
    expect(dialog.querySelector('details[data-release-version="0.3.0"]')?.textContent).toContain('Linux');
    const beta2 = dialog.querySelector<HTMLDetailsElement>('details[data-release-version="0.2.0-beta.2"]');
    const summary = beta2?.querySelector('summary');
    expect([beta2?.open, Boolean(summary)]).toEqual([false, true]);
    summary?.click();
    await flushPromises();
    expect([beta2?.open, Boolean(beta2?.textContent?.includes('WorkBuddy'))]).toEqual([true, true]);
    assertV031(
      dialog,
      [/system settings/i, /offline update/i, /rollback/i, /database/i],
      [/system settings/i, /offline/i, /rollback/i]
    );
    assertUnreleased(dialog, 'en', /unreleased/i, /system settings/i);
  });

  it('localizes trigger, v0.3.1 notes, and unreleased section to Chinese via toggle-lang-btn', async () => {
    const { wrapper, fetchMock } = await mountApp('login');
    await wrapper.find('[data-testid="toggle-lang-btn"]').trigger('click');
    await flushPromises();
    const calls = fetchMock.mock.calls.length;
    const dialog = await openNotes(wrapper, /版本说明/);
    assertV031(
      dialog,
      [/系统设置/, /离线升级/, /回滚/, /数据库/],
      [/系统设置/, /离线升级/, /回滚/]
    );
    assertUnreleased(dialog, 'zh', /未发布/, /系统设置/);
    await closeNotes(fetchMock, calls);
  });
});
