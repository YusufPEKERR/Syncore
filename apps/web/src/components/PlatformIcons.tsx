import { Match, Switch, type Component } from "solid-js";
import type { PlatformId } from "../data/content";

interface PlatformIconProps {
  platform: PlatformId;
  class?: string;
}

export const PlatformIcon: Component<PlatformIconProps> = (props) => {
  const cls = () => props.class ?? "h-5 w-5";

  return (
    <Switch>
      <Match when={props.platform === "windows"}>
        <svg viewBox="0 0 24 24" class={cls()} fill="currentColor" aria-hidden="true">
          <path d="M3 4.5 11.2 3.3v8H3v-6.8Zm9.4-1.4L21 2v9.3h-8.6V3.1ZM3 12.6h8.2v8.1L3 19.5v-6.9Zm9.4 0H21V22l-8.6-1.2v-8.2Z" />
        </svg>
      </Match>
      <Match when={props.platform === "macos"}>
        <svg viewBox="0 0 24 24" class={cls()} fill="currentColor" aria-hidden="true">
          <path d="M16.5 12.6c0-2.1 1.7-3.2 1.8-3.3-1-1.5-2.5-1.7-3.1-1.7-1.3-.1-2.6.8-3.2.8-.7 0-1.7-.8-2.8-.7-1.4 0-2.8.8-3.5 2.1-1.5 2.6-.4 6.5 1.1 8.6.7 1 1.6 2.2 2.7 2.1 1.1 0 1.5-.7 2.8-.7 1.3 0 1.7.7 2.8.7 1.2 0 1.9-1 2.6-2.1.8-1.2 1.2-2.4 1.2-2.4-.1 0-2.4-.9-2.4-3.4ZM14.3 6.2c.6-.7 1-1.7.9-2.7-.9 0-1.9.6-2.5 1.3-.5.6-1 1.6-.9 2.6 1 .1 2-.5 2.5-1.2Z" />
        </svg>
      </Match>
      <Match when={props.platform === "android"}>
        <svg viewBox="0 0 24 24" class={cls()} fill="currentColor" aria-hidden="true">
          <path d="M17.6 9.5 19.4 6.4a.5.5 0 0 0-.2-.7.5.5 0 0 0-.7.2l-1.8 3.1a9.1 9.1 0 0 0-9.4 0L5.5 5.9a.5.5 0 0 0-.7-.2.5.5 0 0 0-.2.7l1.8 3.1A8.4 8.4 0 0 0 3 16.3h18a8.4 8.4 0 0 0-3.4-6.8ZM8.5 13.8a1 1 0 1 1 0-2 1 1 0 0 1 0 2Zm7 0a1 1 0 1 1 0-2 1 1 0 0 1 0 2Z" />
        </svg>
      </Match>
      <Match when={props.platform === "ios"}>
        <svg viewBox="0 0 24 24" class={cls()} fill="none" stroke="currentColor" stroke-width="1.9" aria-hidden="true">
          <rect x="6.5" y="2.5" width="11" height="19" rx="2.8" />
          <path d="M10.5 5.5h3" stroke-linecap="round" />
          <circle cx="12" cy="18.2" r="0.9" fill="currentColor" stroke="none" />
        </svg>
      </Match>
    </Switch>
  );
};

export const DownloadIcon: Component<{ class?: string }> = (props) => (
  <svg
    viewBox="0 0 24 24"
    class={props.class ?? "h-4 w-4"}
    fill="none"
    stroke="currentColor"
    stroke-width="2"
    stroke-linecap="round"
    stroke-linejoin="round"
    aria-hidden="true"
  >
    <path d="M12 3v12" />
    <path d="m7 10 5 5 5-5" />
    <path d="M5 20h14" />
  </svg>
);
