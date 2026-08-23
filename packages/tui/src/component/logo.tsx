import { For } from "solid-js"
import { forcecodeLogoSegments } from "../logo"

export function Logo() {
  return (
    <box flexDirection="column" alignItems="center">
      <For each={forcecodeLogoSegments}>
        {(row) => (
          <box flexDirection="row">
            <For each={row}>
              {(seg) => (
                <text fg={seg.fg} bg={seg.bg} selectable={false}>
                  {seg.text}
                </text>
              )}
            </For>
          </box>
        )}
      </For>
    </box>
  )
}

