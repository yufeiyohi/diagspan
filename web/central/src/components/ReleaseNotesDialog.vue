<script setup lang="ts">
import { computed } from 'vue';
import { ElButton, ElDialog } from 'element-plus';
import { version } from '../../package.json';
import type { I18nInstance, MessageKey } from '../i18n/messages';
import { releaseNotes, unreleasedChanges, type Change, type ReleaseNote } from '../releaseNotes';

const props = defineProps<{
  open: boolean;
  i18n: I18nInstance;
}>();

const emit = defineEmits<{
  (e: 'close'): void;
}>();

const KIND_KEYS: Record<Change['kind'], MessageKey> = {
  added: 'releaseNotesKindAdded',
  changed: 'releaseNotesKindChanged',
  fixed: 'releaseNotesKindFixed',
  compatibility: 'releaseNotesKindCompatibility'
};

type NoteSection =
  | { key: string; unreleased: true; changes: Change[] }
  | (ReleaseNote & { key: string; unreleased: false; current: boolean });

const sections: NoteSection[] = [
  ...(unreleasedChanges.length > 0
    ? [{ key: 'unreleased', unreleased: true as const, changes: unreleasedChanges }]
    : []),
  ...releaseNotes.map((r) => ({
    ...r,
    key: r.version,
    unreleased: false as const,
    current: r.version === version
  }))
];

const visible = computed({
  get: () => props.open,
  set: (val: boolean) => {
    if (!val) emit('close');
  }
});

function handleBeforeClose(done: () => void) {
  done();
  emit('close');
}
</script>

<template>
  <ElDialog
    v-model="visible"
    :title="i18n.t('releaseNotesTitle')"
    width="600px"
    align-center
    destroy-on-close
    append-to-body
    close-on-click-modal
    close-on-press-escape
    :before-close="handleBeforeClose"
  >
    <div v-if="visible" class="rn-body" data-testid="release-notes">
      <component
        :is="sec.unreleased ? 'section' : 'details'"
        v-for="sec in sections"
        :key="sec.key"
        :class="sec.unreleased ? 'rn-unreleased' : 'rn-entry'"
        :data-testid="sec.unreleased ? 'unreleased-changes' : undefined"
        :data-release-version="sec.unreleased ? undefined : sec.version"
        :aria-current="!sec.unreleased && sec.current ? 'true' : undefined"
        :open="sec.unreleased ? undefined : sec.current"
      >
        <div v-if="sec.unreleased" class="rn-unreleased-head">
          <strong class="rn-unreleased-title">{{ i18n.t('releaseNotesUnreleased') }}</strong>
          <span class="rn-hint">{{ i18n.t('releaseNotesUnreleasedHint') }}</span>
        </div>
        <summary v-else class="rn-summary">
          <span class="rn-ver-group">
            <strong class="rn-ver mono">v{{ sec.version }}</strong>
            <span v-if="sec.current" class="rn-tag rn-tag-current">
              {{ i18n.t('releaseNotesCurrent') }}
            </span>
            <span class="rn-tag">{{ sec.platform }}</span>
            <span class="rn-tag" :class="sec.prerelease ? 'rn-tag-pre' : 'rn-tag-stable'">
              {{ i18n.t(sec.prerelease ? 'releaseNotesPrerelease' : 'releaseNotesStable') }}
            </span>
          </span>
          <time class="rn-date mono" :datetime="sec.date">{{ sec.date }}</time>
        </summary>
        <ul class="rn-list">
          <li v-for="(item, idx) in sec.changes" :key="idx" class="rn-item">
            <span class="rn-kind" :class="`rn-kind-${item.kind}`">
              {{ i18n.t(KIND_KEYS[item.kind]) }}
            </span>
            <span class="rn-text">{{ item[i18n.locale.value] }}</span>
          </li>
        </ul>
      </component>
    </div>

    <template #footer>
      <div v-if="visible" class="rn-footer">
        <ElButton data-testid="close-release-notes" @click="emit('close')">
          {{ i18n.t('releaseNotesClose') }}
        </ElButton>
      </div>
    </template>
  </ElDialog>
</template>

<style scoped>
.rn-body {
  display: grid;
  gap: 8px;
  max-height: min(600px, calc(100vh - 164px));
  max-height: min(600px, calc(100dvh - 164px));
  overflow-y: auto;
  overflow-x: hidden;
  padding-right: 4px;
  min-width: 0;
}
.rn-unreleased { border: 1px dashed var(--amber); border-left: 3px solid var(--amber); border-radius: 8px; background: var(--soft); padding: 9px 11px; min-width: 0; }
.rn-unreleased-head { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 8px; margin-bottom: 6px; }
.rn-unreleased-title { font-size: 13px; font-weight: 600; color: var(--amber); }
.rn-hint { font-size: 12px; color: var(--muted); }
.rn-entry { border: 1px solid var(--line); border-radius: 8px; background: var(--paper); min-width: 0; }
.rn-entry[open] { border-color: var(--border); }
.rn-entry[aria-current='true'] { border-color: var(--primary); }
.rn-summary { display: flex; align-items: center; justify-content: space-between; gap: 4px 8px; flex-wrap: wrap; padding: 8px 11px; cursor: pointer; list-style: none; border-radius: 7px; min-width: 0; }
.rn-summary::-webkit-details-marker { display: none; }
.rn-summary:hover { background: var(--soft); }
.rn-summary:focus-visible { outline: 2px solid var(--primary); outline-offset: -2px; }
.rn-ver-group { display: inline-flex; align-items: center; flex-wrap: wrap; gap: 5px; min-width: 0; }
.rn-ver-group::before { content: '▸'; font-size: 11px; color: var(--muted); display: inline-block; transition: transform 0.15s; }
.rn-entry[open] .rn-ver-group::before { transform: rotate(90deg); }
.rn-ver { font-size: 13px; font-weight: 600; color: var(--ink); }
.rn-date { font-size: 12px; color: var(--muted); white-space: nowrap; }
.rn-tag { font-size: 11px; font-weight: 500; line-height: 1.4; padding: 1px 6px; border-radius: 4px; background: var(--soft); color: var(--muted); white-space: nowrap; }
.rn-tag-current { background: var(--pale); color: var(--primary); font-weight: 600; }
.rn-tag-pre { background: var(--sand); color: var(--amber); }
.rn-tag-stable { background: var(--mint); color: var(--teal); }
.rn-list { margin: 0; padding: 7px 11px 10px; border-top: 1px solid var(--line); list-style: none; display: grid; gap: 5px; }
.rn-unreleased .rn-list { padding: 0; border-top: 0; }
.rn-item { display: flex; align-items: baseline; gap: 7px; font-size: 13px; line-height: 1.5; color: var(--text); min-width: 0; }
.rn-kind { flex: none; font-size: 11px; font-weight: 600; line-height: 1.35; padding: 1px 6px; border-radius: 4px; white-space: nowrap; }
.rn-kind-added { background: var(--mint); color: var(--teal); }
.rn-kind-changed { background: var(--pale); color: var(--primary); }
.rn-kind-fixed { background: var(--sand); color: var(--amber); }
.rn-kind-compatibility { background: var(--rose); color: var(--red); }
.rn-text { min-width: 0; overflow-wrap: anywhere; }
.rn-footer { display: flex; justify-content: flex-end; }
@media (max-width: 480px) { .rn-item { flex-wrap: wrap; gap: 2px 6px; } }
</style>
