<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { ElAlert, ElButton, ElDialog } from 'element-plus';
import type { I18nInstance, MessageKey } from '../i18n/messages';

const props = defineProps<{
  open: boolean;
  i18n: I18nInstance;
  submitting: boolean;
  errorKey: MessageKey | null;
}>();

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'confirm'): void;
}>();

const confirmed = ref(false);

watch(
  () => props.open,
  () => {
    confirmed.value = false;
  },
  { immediate: true }
);

const visible = computed({
  get: () => props.open,
  set: (val: boolean) => {
    if (!val && !props.submitting) {
      emit('close');
    }
  }
});

function handleConfirm() {
  if (!confirmed.value || props.submitting) return;
  emit('confirm');
}
</script>

<template>
  <ElDialog
    v-model="visible"
    :title="i18n.t('adminHistoryCleanupDialogTitle')"
    width="480px"
    destroy-on-close
    append-to-body
    :close-on-click-modal="!submitting"
    :close-on-press-escape="!submitting"
  >
    <div v-if="visible" class="formgrid" data-testid="admin-history-cleanup-dialog">
      <ElAlert
        type="warning"
        :title="i18n.t('adminHistoryCleanupDialogWarning')"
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
        data-testid="admin-history-cleanup-error"
      />

      <label class="row" style="cursor: pointer; align-items: flex-start">
        <input
          v-model="confirmed"
          type="checkbox"
          :disabled="submitting"
          data-testid="admin-history-cleanup-confirm-checkbox"
        />
        <span>{{ i18n.t('adminHistoryCleanupConfirmCheckbox') }}</span>
      </label>
    </div>

    <template #footer>
      <div class="row" style="justify-content: flex-end">
        <ElButton :disabled="submitting" @click="emit('close')">
          {{ i18n.t('cancelAction') }}
        </ElButton>
        <ElButton
          type="danger"
          :loading="submitting"
          :disabled="!confirmed || submitting"
          data-testid="admin-history-cleanup-confirm-btn"
          @click="handleConfirm"
        >
          {{ i18n.t('adminHistoryCleanupConfirmAction') }}
        </ElButton>
      </div>
    </template>
  </ElDialog>
</template>
