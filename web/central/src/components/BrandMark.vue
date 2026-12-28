<script setup lang="ts">
import serverIconUrl from '../assets/diagspan-server.svg';

defineProps<{
  subtitle?: string;
}>();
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
    <span>DiagSpan</span>
    <span v-if="subtitle" class="cn">{{ subtitle }}</span>
  </div>
</template>
