import type { Argv } from "yargs"
import { cmd } from "./cmd"
import { effectCmd, fail } from "../effect-cmd"
import { UI } from "../ui"
import { Auth } from "../../auth"
import * as Prompt from "../effect/prompt"
import { Effect, Option } from "effect"

const promptValue = <Value>(value: Option.Option<Value>) => {
  if (Option.isNone(value)) return Effect.die(new UI.CancelledError())
  return Effect.succeed(value.value)
}

export const ConfigSetCommand = effectCmd({
  command: "set <key> [value]",
  aliases: ["set-key"],
  describe: "set configuration value or provider API key (BYOK)",
  instance: false,
  builder: (yargs: Argv) =>
    yargs
      .positional("key", {
        describe: "configuration key (e.g. openrouter_key, openai_key, anthropic_key, google_key, groq_key)",
        type: "string",
        demandOption: true,
      })
      .positional("value", {
        describe: "value to set",
        type: "string",
      }),
  handler: Effect.fn("Cli.config.set")(function* (args) {
    const authSvc = yield* Auth.Service
    const key = args.key.toLowerCase().trim()

    if (
      key.endsWith("_key") ||
      key.endsWith("_api_key") ||
      ["openrouter", "openai", "anthropic", "google", "groq", "deepseek", "mistral"].includes(key)
    ) {
      let provider = key.replace(/_(api_)?key$/, "").trim()
      if (provider === "gemini") provider = "google"
      if (provider === "claude") provider = "anthropic"

      let val = args.value?.trim()
      if (!val) {
        const p = yield* Prompt.password({
          message: "Enter API key for " + provider,
          validate: (x) => (x && x.length > 0 ? undefined : "API key is required"),
        })
        val = yield* promptValue(p)
      }

      yield* Effect.orDie(authSvc.set(provider, { type: "api", key: val }))
      UI.empty()
      yield* Prompt.intro("Direct BYOK Configuration")
      yield* Prompt.log.success("Successfully saved custom API key for " + provider)
      yield* Prompt.outro("Direct provider routing active - OpenCode Zen rate limits bypassed for " + provider)
      return
    }

    return yield* fail(
      "Unknown config key '" +
        args.key +
        "'. Supported keys: openrouter_key, openai_key, anthropic_key, google_key, groq_key, deepseek_key",
    )
  }),
})

export const ConfigGetCommand = effectCmd({
  command: "get [key]",
  describe: "get configuration value or list active BYOK provider keys",
  instance: false,
  builder: (yargs: Argv) =>
    yargs.positional("key", {
      describe: "configuration key",
      type: "string",
    }),
  handler: Effect.fn("Cli.config.get")(function* (args) {
    const authSvc = yield* Auth.Service
    const all = yield* Effect.orDie(authSvc.all())

    UI.empty()
    yield* Prompt.intro("Configured Direct Providers (BYOK)")
    for (const [provider, info] of Object.entries(all)) {
      if (args.key && !provider.includes(args.key.replace(/_(api_)?key$/, ""))) continue
      const masked = info.type === "api" ? info.key.slice(0, 7) + "..." + info.key.slice(-4) : info.type
      yield* Prompt.log.info(provider.padEnd(16) + " " + UI.Style.TEXT_DIM + masked)
    }
    yield* Prompt.outro("Done")
  }),
})

export const ConfigCommand = cmd({
  command: "config",
  describe: "manage ForceCode configuration and custom API keys (BYOK)",
  builder: (yargs) =>
    yargs
      .command(ConfigSetCommand)
      .command(ConfigGetCommand)
      .demandCommand(),
  async handler() {},
})
