<script setup lang="ts">
import { computed, ref } from 'vue';
import { version } from '../../package.json';
import serverIconUrl from '../assets/diagspan-server.svg';
import type { I18nInstance } from '../i18n/messages';
import ReleaseNotesDialog from './ReleaseNotesDialog.vue';

const props = defineProps<{
  i18n: I18nInstance;
  subtitle?: string;
}>();

const releaseNotesOpen = ref(false);
const versionTriggerLabel = computed(
  () => `${props.i18n.t('releaseNotesTitle')} (v${version})`
);
</script>

<template>
  <div class="brand">
    <img
      :src="serverIconUrl"
      alt="DiagSpan"
      data-testid="brand-icon"
      width="34"
      height="34"
    />
    <span class="brand-wordmark">
      <span class="brand-title">DiagSpan</span>
      <button
        type="button"
        class="brand-version"
        data-testid="central-version"
        aria-haspopup="dialog"
        :title="versionTriggerLabel"
        :aria-label="versionTriggerLabel"
        @click="releaseNotesOpen = true"
      >v{{ version }}</button>
    </span>
    <span v-if="subtitle" class="cn">{{ subtitle }}</span>
    <ReleaseNotesDialog
      v-if="releaseNotesOpen"
      :open="releaseNotesOpen"
      :i18n="i18n"
      @close="releaseNotesOpen = false"
    />
  </div>
</template>

<style scoped>
.brand-wordmark {
  display: inline-flex;
  flex-direction: column;
  align-items: flex-start;
  justify-content: center;
  gap: 2px;
  min-width: 0;
  text-align: left;
  white-space: nowrap;
}

.brand-title {
  line-height: 1.1;
}

.brand-version {
  appearance: none;
  margin: 0;
  padding: 0;
  border: 0;
  border-radius: 3px;
  background: transparent;
  font-family: inherit;
  font-size: 12px;
  font-weight: 500;
  line-height: 1.15;
  letter-spacing: 0;
  color: currentColor;
  opacity: 0.78;
  white-space: nowrap;
  user-select: text;
  cursor: pointer;
  text-decoration: underline dotted;
  text-decoration-thickness: 1px;
  text-underline-offset: 2px;
  transition: opacity 0.15s;
}

.brand-version:hover {
  opacity: 1;
  text-decoration-style: solid;
}

.brand-version:focus-visible {
  opacity: 1;
  outline: 2px solid #77a9ff;
  outline-offset: 2px;
}
</style>
