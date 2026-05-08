-- spec/ai-builtin-guardrails/01-schema_spec.lua
--
-- Schema-level tests. These exercise `kong.db.schema` directly without
-- starting Kong. They are the fastest tests in the suite and the canonical
-- regression net for the plugin's policy DSL.
--
-- Run only this file: make test-schema
-- (or:  pongo run -- -o gtest --tags=schema spec/ai-builtin-guardrails/01-schema_spec.lua)
 
local PLUGIN_NAME = "ai-builtin-guardrails"
 
-- helpers.validate_plugin_config_schema is the canonical way to round-trip
-- a config table through the plugin schema and the entity_checks block.
local helpers = require "spec.helpers"
local v = helpers.validate_plugin_config_schema
local schema_def = require("kong.plugins." .. PLUGIN_NAME .. ".schema")
 
 
describe(PLUGIN_NAME .. " - schema", function()
 
  -- =========================================================================
  -- Defaults
  -- =========================================================================
 
  it("#schema accepts an empty config", function()
    -- Empty config should be legal: the plugin then becomes a no-op.
    -- This is intentional so it can be enabled in front of a service before
    -- any rules are written, without breaking traffic.
    assert(v({}, schema_def))
  end)
 
  it("#schema fills in sensible defaults", function()
    local ok, _, validated = v({}, schema_def)
    assert(ok)
    assert.equal("INPUT",                     validated.config.guarding_mode)
    assert.equal("concatenate_user_content",  validated.config.text_source)
    assert.equal(true,                        validated.config.stop_on_first_block)
    assert.equal(0,                           #validated.config.rules)
  end)
 
  -- =========================================================================
  -- Field-level validation
  -- =========================================================================
 
  it("#schema rejects an unknown guarding_mode", function()
    local ok, err = v({ guarding_mode = "MAYBE" }, schema_def)
    assert.is_nil(ok)
    assert.is_string(err.config.guarding_mode)
  end)
 
  it("#schema rejects unknown text_source", function()
    local ok, err = v({ text_source = "every_other_word" }, schema_def)
    assert.is_nil(ok)
    assert.is_string(err.config.text_source)
  end)
 
  it("#schema rejects status_code outside [100, 599]", function()
    local ok, err = v({
      on_failure = { status_code = 42 }
    }, schema_def)
    assert.is_nil(ok)
    assert.is_truthy(err.config)
  end)
 
  -- =========================================================================
  -- Rules array
  -- =========================================================================
 
  it("#schema accepts a minimal regex_match rule", function()
    assert(v({
      rules = {
        { validator = "regex_match",
          on_fail   = "BLOCK",
          config    = { allow_patterns = "what,how,explain",
                        deny_patterns  = "hack,phish" },
        }
      }
    }, schema_def))
  end)
 
  it("#schema accepts on_fail values BLOCK / REDACT / FLAG", function()
    for _, mode in ipairs({ "BLOCK", "REDACT", "FLAG" }) do
      assert(v({
        rules = {
          { validator = "deny_keywords", on_fail = mode,
            config = { keywords = "alpha,beta" } }
        }
      }, schema_def), "should accept on_fail=" .. mode)
    end
  end)
 
  it("#schema rejects an unknown on_fail", function()
    local ok, err = v({
      rules = {
        { validator = "deny_keywords", on_fail = "MURDER",
          config = { keywords = "alpha" } }
      }
    }, schema_def)
    assert.is_nil(ok)
    assert.is_truthy(err.config)
  end)
 
  it("#schema requires `validator` on each rule", function()
    local ok, err = v({
      rules = { { on_fail = "BLOCK" } }
    }, schema_def)
    assert.is_nil(ok)
    assert.is_truthy(err.config)
  end)
 
  -- =========================================================================
  -- Cross-field entity check (guarding_mode vs rule.phase)
  -- =========================================================================
 
  it("#schema rejects OUTPUT-phase rule when guarding_mode=INPUT", function()
    local ok, err = v({
      guarding_mode = "INPUT",
      rules = {
        { validator = "json_schema", phase = "OUTPUT" }
      }
    }, schema_def)
    -- entity_checks errors surface at the top level, not under .config.
    assert.is_nil(ok)
    assert.is_truthy(err)
  end)
 
  it("#schema rejects INPUT-phase rule when guarding_mode=OUTPUT", function()
    local ok, err = v({
      guarding_mode = "OUTPUT",
      rules = {
        { validator = "deny_keywords", phase = "INPUT",
          config = { keywords = "x" } }
      }
    }, schema_def)
    assert.is_nil(ok)
    assert.is_truthy(err)
  end)
 
  it("#schema accepts BOTH-phase rule under any guarding_mode", function()
    for _, mode in ipairs({ "INPUT", "OUTPUT", "BOTH" }) do
      assert(v({
        guarding_mode = mode,
        rules = {
          { validator = "deny_keywords", phase = "BOTH",
            config = { keywords = "x" } }
        }
      }, schema_def))
    end
  end)
 
  -- =========================================================================
  -- config_json escape hatch (nested arrays / numbers)
  -- =========================================================================
 
  it("#schema accepts a nested config via config_json", function()
    assert(v({
      rules = {
        { validator = "topic_deny",
          config_json = [[{
            "topics": {
              "finance": { "threshold": 2,
                           "keywords": ["stock","invest","portfolio"] }
            }
          }]],
        }
      }
    }, schema_def))
  end)
 
  it("#schema accepts on_failure.reveal_violations toggle", function()
    local ok, _, validated = v({
      on_failure = { reveal_violations = true, message = "nope" }
    }, schema_def)
    assert(ok)
    assert.equal(true,    validated.config.on_failure.reveal_violations)
    assert.equal("nope",  validated.config.on_failure.message)
  end)
 
  -- =========================================================================
  -- Realistic full-policy round-trip
  -- =========================================================================
 
  it("#schema accepts a realistic production-shaped policy", function()
    assert(v({
      guarding_mode       = "BOTH",
      text_source         = "concatenate_user_content",
      stop_on_first_block = true,
      on_failure = {
        action      = "BLOCK",
        status_code = 400,
        message     = "Request blocked by guardrail policy",
      },
      rules = {
        { validator = "invisible_chars", on_fail = "REDACT", phase = "INPUT" },
        { validator = "deny_keywords", on_fail = "BLOCK",   phase = "INPUT",
          config   = { keywords = "jailbreak,dan mode,bypass auth" } },
        { validator = "prompt_injection", on_fail = "BLOCK", phase = "INPUT" },
        { validator = "pii", on_fail = "REDACT", phase = "BOTH",
          config_json = [[{ "categories": ["email","phone","ssn","credit_card"] }]],
        },
        { validator = "secrets", on_fail = "BLOCK", phase = "BOTH" },
        { validator = "token_limit", phase = "BOTH",
          config_json = [[{ "max_input_tokens": 4000, "max_output_tokens": 2000 }]],
        },
      }
    }, schema_def))
  end)
end)