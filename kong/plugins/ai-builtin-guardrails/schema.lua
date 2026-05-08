-- kong/plugins/ai-builtin-guardrails/schema.lua
--
-- Policy schema for the built-in guardrails plugin.
--
-- The shape intentionally mirrors `ai-custom-guardrail` (third-party HTTP
-- service) on its top-level fields so that swapping in this plugin is
-- typically a one-line change. The major addition is `rules[]`: an ordered
-- list of validator configurations that the local engine will execute.
 
local typedefs = require "kong.db.schema.typedefs"
 
 
-- ---------------------------------------------------------------------------
-- Per-rule sub-schema (one entry in `config.rules`)
-- ---------------------------------------------------------------------------
-- We keep the per-validator config as an open `map<string, any>` so that
-- new validators can be added without schema migrations. Each validator's
-- `configure(cfg)` method is responsible for its own type checking and is
-- exercised by the unit tests in spec/02-validators_spec.lua.
local rule_record = {
  type = "record",
  fields = {
    -- Name of the validator to invoke. Must match a key registered in
    -- `validators/init.lua`. We intentionally do NOT enumerate the names
    -- here in `one_of`, because validators can be added by dropping a file;
    -- instead we validate the name at plugin init via a custom check.
    { validator = { type = "string", required = true } },
 
    -- What to do when this validator reports a violation.
    --   BLOCK  → return the configured failure status to the caller
    --   REDACT → mutate the text and continue down the chain
    --   FLAG   → continue, but record violation in kong.ctx.shared
    { on_fail = {
        type = "string",
        default = "BLOCK",
        one_of = { "BLOCK", "REDACT", "FLAG" },
    }},
 
    -- Restrict this rule to a phase. Defaults to whichever phases the
    -- top-level `guarding_mode` permits.
    { phase = {
        type = "string",
        default = "BOTH",
        one_of = { "INPUT", "OUTPUT", "BOTH" },
    }},
 
    -- Free-form validator config. Schema is validator-defined.
    { config = { type = "map",
        keys = { type = "string" },
        values = { type = "string" },  -- typedefs.json_object equivalent
        required = false,
    }},
 
    -- Allow validator config to carry structured/nested values too.
    -- We accept either `config` (flat string map for simple cases) or
    -- `config_json` (JSON-encoded for nested arrays / numbers).
    { config_json = { type = "string", required = false } },
  },
}
 
 
-- ---------------------------------------------------------------------------
-- on_failure block: shared across rules unless overridden per-rule
-- ---------------------------------------------------------------------------
local on_failure_record = {
  type = "record",
  fields = {
    { action = {
        type = "string",
        default = "BLOCK",
        one_of = { "BLOCK", "REDACT", "FLAG" },
    }},
    { status_code = {
        type = "integer",
        default = 400,
        between = { 100, 599 },
    }},
    { message = {
        type = "string",
        default = "Request blocked by guardrail policy",
    }},
    -- If true, the response body includes the names of the violated
    -- validators. Useful for debugging; usually false in production.
    { reveal_violations = { type = "boolean", default = false } },
  },
}
 
 
return {
  name = "ai-builtin-guardrails",
  fields = {
    { protocols = typedefs.protocols_http },
    { config = {
        type = "record",
        fields = {
 
          -- Which side of the proxy we guard.
          { guarding_mode = {
              type = "string",
              default = "INPUT",
              one_of = { "INPUT", "OUTPUT", "BOTH" },
          }},
 
          -- How to extract text out of an OpenAI-format chat payload.
          --   last_user_content        : just the last `role=user` message
          --   concatenate_user_content : all `role=user` messages joined
          --   concatenate_all_content  : every message joined
          { text_source = {
              type = "string",
              default = "concatenate_user_content",
              one_of = {
                "last_user_content",
                "concatenate_user_content",
                "concatenate_all_content",
              },
          }},
 
          -- If true, the chain stops at the first BLOCK violation.
          -- If false, all rules run and violations are aggregated.
          { stop_on_first_block = { type = "boolean", default = true } },
 
          -- Default failure action. Each rule may override its own on_fail
          -- but the response shape comes from this block.
          { on_failure = on_failure_record },
 
          -- Ordered list of validator rules. Empty list = pass-through
          -- (useful for staged rollouts where the plugin is bound but
          -- not yet enforcing anything).
          { rules = {
              type = "array",
              elements = rule_record,
              default = {},
          }},
 
          -- Validators may need shared resources (e.g., a token estimator
          -- model name). Anything global goes here.
          { defaults = {
              type = "record",
              fields = {
                { token_model = { type = "string", default = "cl100k_base" } },
                { language_default = { type = "string", default = "en" } },
              },
              default = {
                token_model = "cl100k_base",
                language_default = "en",
              },
          }},
        },
    }},
  },
 
  -- ---------------------------------------------------------------------
  -- Cross-field validations
  -- ---------------------------------------------------------------------
  entity_checks = {
    -- If guarding_mode = INPUT, a rule with phase = OUTPUT is meaningless
    -- and almost certainly a misconfiguration. We surface that as an error.
    { custom_entity_check = {
        field_sources = { "config.guarding_mode", "config.rules" },
        fn = function(entity)
          local mode = entity.config and entity.config.guarding_mode
          local rules = (entity.config and entity.config.rules) or {}
          for i, rule in ipairs(rules) do
            if mode == "INPUT" and rule.phase == "OUTPUT" then
              return nil, "rules[" .. i .. "] has phase=OUTPUT but " ..
                          "config.guarding_mode is INPUT"
            end
            if mode == "OUTPUT" and rule.phase == "INPUT" then
              return nil, "rules[" .. i .. "] has phase=INPUT but " ..
                          "config.guarding_mode is OUTPUT"
            end
          end
          return true
        end,
    }},
  },
}