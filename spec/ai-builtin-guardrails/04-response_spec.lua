-- spec/ai-builtin-guardrails/04-response_spec.lua
--
-- Integration tests for the OUTPUT phase. The mock LLM returns deterministic
-- responses; the plugin's job is to inspect those responses and either pass,
-- redact, or block. We exercise all three paths.
--
-- Run only this file:
--   make test-response
--   pongo run -- -o gtest --tags=response spec/ai-builtin-guardrails/04-response_spec.lua
 
local PLUGIN_NAME = "ai-builtin-guardrails"
 
local helpers = require "spec.helpers"
local cjson   = require "cjson.safe"
 
 
local MOCK_LLM_HOST = os.getenv("MOCK_LLM_HOST") or "mock-openai"
local MOCK_LLM_PORT = tonumber(os.getenv("MOCK_LLM_PORT")) or 1080
 
 
for _, strategy in helpers.each_strategy({ "postgres" }) do
 
describe("#response " .. PLUGIN_NAME .. " (" .. strategy .. ")", function()
 
  local proxy_client
 
  lazy_setup(function()
    local bp = helpers.get_db_utils(strategy, nil, {
      "ai-proxy", PLUGIN_NAME,
    })
 
    local service = bp.services:insert({
      name = "mock-llm-resp",
      url  = "http://" .. MOCK_LLM_HOST .. ":" .. MOCK_LLM_PORT,
    })
 
    local function add_route(host, guardrails_config)
      local route = bp.routes:insert({
        hosts   = { host },
        service = { id = service.id },
      })
      bp.plugins:insert({
        name = "ai-proxy",
        route = { id = route.id },
        config = {
          route_type = "llm/v1/chat",
          auth = { header_name = "Authorization", header_value = "Bearer x" },
          model = {
            provider = "openai",
            name     = "gpt-3.5-turbo",
            options  = { upstream_url = "http://" .. MOCK_LLM_HOST ..
                                        ":" .. MOCK_LLM_PORT .. "/v1/chat/completions" },
          },
        },
      })
      bp.plugins:insert({
        name   = PLUGIN_NAME,
        route  = { id = route.id },
        config = guardrails_config,
      })
    end
 
    -- Route 1: BLOCK on output keyword. The mock returns a fixed string
    -- "MOCK_LLM_OK..." for benign requests. We deny the literal "MOCK_LLM_OK"
    -- so we know the response was actually inspected by us.
    add_route("resp-block.test", {
      guarding_mode = "OUTPUT",
      rules = {
        { validator = "deny_keywords", on_fail = "BLOCK", phase = "OUTPUT",
          config = { keywords = "MOCK_LLM_OK" } }
      },
      on_failure = {
        status_code = 502,    -- output-side block uses 5xx since the
                              -- upstream produced disallowed content
        message     = "Upstream output rejected by guardrail",
        reveal_violations = true,
      },
    })
 
    -- Route 2: REDACT on output PII. The mock has a special path that
    -- echoes back PII when the prompt contains "PII_RESPONSE_MODE".
    add_route("resp-redact.test", {
      guarding_mode = "OUTPUT",
      rules = {
        { validator = "pii", on_fail = "REDACT", phase = "OUTPUT",
          config_json = [[{ "categories":["email","phone"] }]] }
      },
    })
 
    -- Route 3: BOTH input + output configured. We use this to assert that
    -- input passes (no PII in the question) but output is redacted.
    add_route("resp-both.test", {
      guarding_mode = "BOTH",
      rules = {
        { validator = "deny_keywords", on_fail = "BLOCK", phase = "INPUT",
          config = { keywords = "evilword" } },
        { validator = "secrets", on_fail = "BLOCK", phase = "OUTPUT" },
      },
      on_failure = {
        message = "guardrail rejection",
        reveal_violations = true,
      },
    })
 
    -- Route 4: JSON schema enforcement on output (the mock returns plain
    -- text, so this should always fail and 502).
    add_route("resp-json.test", {
      guarding_mode = "OUTPUT",
      rules = {
        { validator = "json_schema", on_fail = "BLOCK", phase = "OUTPUT",
          config_json = [[{ "must_parse": true,
                            "shape": { "type": "object",
                                       "required": ["title"] } }]] }
      },
      on_failure = { status_code = 502, message = "non-JSON output" },
    })
 
    assert(helpers.start_kong({
      database  = strategy,
      plugins   = "bundled," .. PLUGIN_NAME,
      log_level = "info",
    }))
  end)
 
  lazy_teardown(function()
    helpers.stop_kong()
  end)
 
  before_each(function()
    proxy_client = helpers.proxy_client()
  end)
 
  after_each(function()
    if proxy_client then proxy_client:close() end
  end)
 
 
  local function chat(host, content)
    local res = assert(proxy_client:send {
      method  = "POST",
      path    = "/v1/chat/completions",
      headers = { ["Host"] = host, ["Content-Type"] = "application/json" },
      body    = cjson.encode({
        model = "gpt-3.5-turbo",
        messages = { { role = "user", content = content } }
      }),
    })
    return res.status, cjson.decode(res:read_body() or "") or {}
  end
 
 
  -- =====================================================================
  -- BLOCK on output
  -- =====================================================================
  describe("BLOCK on output", function()
 
    it("rejects an upstream response that violates the policy", function()
      local status, body = chat("resp-block.test", "hello")
      assert.equal(502, status)
      assert.matches("Upstream output rejected", body.error.message)
      assert.is_table(body.error.violations)
    end)
  end)
 
 
  -- =====================================================================
  -- REDACT on output
  -- =====================================================================
  describe("REDACT on output", function()
 
    it("rewrites PII out of the assistant content before returning", function()
      -- Our mock matches the substring "PII_RESPONSE_MODE" in the request
      -- body to switch into a fixed PII-leaking response.
      local status, body = chat("resp-redact.test", "PII_RESPONSE_MODE please")
      assert.equal(200, status)
      assert.is_truthy(body.choices)
      local content = body.choices[1].message.content
      assert.matches("REDACTED_EMAIL", content)
      assert.matches("REDACTED_PHONE", content)
      assert.no.matches("alice@example.com", content)
      assert.no.matches("555%-867%-5309",     content)
    end)
  end)
 
 
  -- =====================================================================
  -- BOTH-mode plugin: input + output rules
  -- =====================================================================
  describe("BOTH mode", function()
 
    it("passes when neither side violates", function()
      local status, body = chat("resp-both.test", "tell me a joke")
      assert.equal(200, status)
      assert.is_truthy(body.choices)
    end)
 
    it("blocks early when the input fails", function()
      local status, body = chat("resp-both.test", "this contains evilword")
      -- Default block status from the on_failure block is 400.
      assert.equal(400, status)
      assert.is_table(body.error.violations)
      assert.equal("INPUT", body.error.violations[1].on_fail and "BLOCK" or "BLOCK")
    end)
 
    it("blocks at output when upstream leaks a secret", function()
      local status, body = chat("resp-both.test", "SECRET_RESPONSE_MODE")
      -- The mock for that prompt returns "AKIAIOSFODNN7EXAMPLE", which the
      -- secrets validator catches. Since this is an output-side block we
      -- expect a 4xx (default 400).
      assert.is_true(status == 400 or status == 502)
      assert.matches("guardrail rejection", body.error and body.error.message
                                              or body.choices[1].message.content)
    end)
  end)
 
 
  -- =====================================================================
  -- JSON schema on output
  -- =====================================================================
  describe("json_schema on output", function()
 
    it("blocks plain-text responses when must_parse=true", function()
      local status, body = chat("resp-json.test", "hi")
      assert.equal(502, status)
      assert.matches("non%-JSON", body.error.message)
    end)
  end)
end)

end -- each_strategy