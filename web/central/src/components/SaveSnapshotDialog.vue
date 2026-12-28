<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { ElAlert, ElButton, ElDialog } from 'element-plus';
import type { I18nInstance, MessageKey } from '../i18n/messages';
import type { SessionDiagnosticsDto } from '../types/api';
import { formatLocalTime } from '../utils/format';

const props = defineProps<{
  diagnostics: SessionDiagnosticsDto | null;
  open: boolean;
  i18n: I18nInstance;
  submitting: boolean;
  errorKey: MessageKey | null;
}>();

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'confirm', payload: { sessionId: string; generation: number }): void;
}>();

const confirmed = ref(false);

watch(
  () => [props.open, props.diagnostics?.sessionId, props.diagnostics?.generation],
  () => {
    confirmed.value = false;
  },
  { immediate: true }
);

const visible = computed({
  get: () => props.open && props.diagnostics !== null,
  set: (val: boolean) => {
    if (!val && !props.submitting) {
      emit('close');
    }
  }
});

function handleConfirm() {
  if (!props.diagnostics || !confirmed.value || props.submitting) return;
  emit('confirm', {
    sessionId: props.diagnostics.sessionId,
    generation: props.diagnostics.generation
  });
}
</script>

<template>
  <ElDialog
    v-model="visible"
    :title="i18n.t('saveSnapshotDialogTitle')"
    width="520px"
    destroy-on-close
    append-to-body
    :close-on-click-modal="!submitting"
    :close-on-press-escape="!submitting"
  >
    <div v-if="visible && diagnostics" class="formgrid" data-testid="save-snapshot-dialog">
      <div class="facts">
        <div class="fact">
          <small>{{ i18n.t('colDevice') }}</small>
          <strong>{{ diagnostics.computerName }}</strong>
        </div>
        <div class="fact">
          <small>{{ i18n.t('diagGeneration') }}</small>
          <span class="mono">{{ diagnostics.generation }}</span>
        </div>
        <div class="fact">
          <small>{{ i18n.t('diagCollectedAtLabel') }}</small>
          <span class="mono">
            {{
              diagnostics.overview
                ? formatLocalTime(diagnostics.overview.collectedAtUtc, i18n.locale.value)
                : '—'
            }}
          </span>
        </div>
        <div class="fact">
          <small>{{ i18n.t('historyColTicket') }}</small>
          <span class="mono">{{ diagnostics.work.ticket || '—' }}</span>
        </div>
      </div>

      <ElAlert
        type="info"
        :title="i18n.t('saveSnapshotAuthNotice')"
        show-icon
        :closable="false"
      />

      <ElAlert
        v-if="errorKey"
        type="error"
        :title="i18n.t(errorKey)"
        show-icon
        :closable="false"
        role="alert"
        data-testid="save-snapshot-error"
      />

      <label class="row" style="cursor: pointer; align-items: flex-start">
        <input
          v-model="confirmed"
          type="checkbox"
          :disabled="submitting"
          data-testid="save-snapshot-confirm-checkbox"
        />
        <span>{{ i18n.t('saveSnapshotConfirmCheckbox') }}</span>
      </label>
    </div>

    <template #footer>
      <div class="row" style="justify-content: flex-end">
        <ElButton :disabled="submitting" @click="emit('close')">
          {{ i18n.t('cancelAction') }}
        </ElButton>
        <ElButton
          type="primary"
          :loading="submitting"
          :disabled="!confirmed || submitting || !diagnostics"
          data-testid="save-snapshot-confirm-btn"
          @click="handleConfirm"
        >
          {{ i18n.t('saveSnapshotConfirmAction') }}
        </ElButton>
      </div>
    </template>
  </ElDialog>
</template>
