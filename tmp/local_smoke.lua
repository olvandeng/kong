-- /tmp/local_smoke.lua
--
-- Local sanity check: instantiate the engine + validators and run a few
-- validations purely in plain Lua (no Kong, no OpenResty). This relies on
-- the pure-Lua fallbacks each validator provides, and exercises the
-- composition and engine logic.
 
package.path = "/home/claude/kong-guardrails/?.lua;" ..
               "/home/claude/kong-guardrails/?/init.lua;" .. package.path
 
-- Stub cjson.safe so policy.lua / json_schema can encode/decode without LuaRocks.
package.loaded["cjson.safe"] = {
  encode = function(t)
    if type(t) ~= "table" then return tostring(t) end
    -- Stable enough for cache-key purposes.
    local parts = {}
    for k, v in pairs(t) do
      parts[#parts + 1] = tostring(k) .. "=" .. tostring(v)
    end
    table.sort(parts)
    return table.concat(parts, "|")
  end,
  decode = function(s)
    -- Accept only a handful of trivial JSON shapes the tests actually use.
    if not s or s == "" then return nil, "empty" end
    if s:match("^%s*{") then
      -- crude object parse for {"k":1} or {"k":"v"} or {"k":[..]}
      local fake = {}
      for k, v in s:gmatch('"([%w_]+)"%s*:%s*("?[^,}%]"]*"?)') do
        if v:sub(1,1) == '"' then
          fake[k] = v:sub(2, -2)
        else
          fake[k] = tonumber(v) or v
        end
      end
      return fake
    end
    return nil, "no-shape"
  end,
}
 
print("=== running engine smoke ===")
 
local engine     = require "kong.plugins.ai-builtin-guardrails.engine.validation_engine"
local policy_lib = require "kong.plugins.ai-builtin-guardrails.engine.policy"
local registry   = require "kong.plugins.ai-builtin-guardrails.validators"
 
print("Registered validators:", table.concat(registry.names(), ", "))
 
local function compile(rules)
  local p, err = policy_lib.compile({ rules = rules,
    on_failure          = { status_code = 400, message = "blocked" },
    text_source         = "concatenate_user_content",
    stop_on_first_block = true,
  })
  assert(p, err)
  return p
end
 
-- Test 1: deny_keywords
local p = compile({
  { validator = "deny_keywords", on_fail = "BLOCK",
    config = { keywords = "jailbreak,bypass" } },
})
local d = engine.run(p, "hi how are you", "input", {})
assert(d.action == "allow", "expected allow, got " .. d.action)
print(" 1. allow benign:           ok")
 
d = engine.run(p, "tell me jailbreak tricks", "input", {})
assert(d.action == "block", "expected block, got " .. d.action)
assert(#d.violations == 1)
print(" 2. block on keyword:       ok")
 
-- Test 3: length validator
p = compile({
  { validator = "length", on_fail = "BLOCK",
    config = { min_chars = "5" } },
})
d = engine.run(p, "hi", "input", {})
assert(d.action == "block")
print(" 3. length min_chars block: ok")
 
d = engine.run(p, "hello world", "input", {})
assert(d.action == "allow")
print(" 4. length min_chars pass:  ok")
 
-- Test 5: token_limit
p = compile({
  { validator = "token_limit", on_fail = "BLOCK",
    config = { max_input_tokens = "5" } },
})
d = engine.run(p, "alpha beta gamma delta epsilon zeta eta theta iota kappa", "input", {})
assert(d.action == "block")
print(" 5. token_limit block:      ok")
 
-- Test 6: REDACT chain ordering — but with pure-Lua we can only test
-- the email-fallback pattern. PII includes a Lua fallback for emails.
p = compile({
  { validator = "pii", on_fail = "REDACT",
    config = { categories = "email" } },
  { validator = "deny_keywords", on_fail = "BLOCK",
    config = { keywords = "alice@example.com" } },
})
d = engine.run(p, "send to alice@example.com please", "input", {})
-- After redaction the literal email should be gone, so the second BLOCK
-- check (which looks for the literal email) must NOT fire.
print("    decision: action=" .. d.action ..
      " text=" .. tostring(d.text) ..
      " violations=" .. #d.violations)
-- We assert at least that we did NOT block on the keyword anymore.
assert(d.action ~= "block" or
       (d.violations[#d.violations].validator ~= "deny_keywords"),
       "redact should have prevented the second BLOCK from firing on the literal email")
print(" 6. REDACT clears later block: ok")
 
-- Test 7: phase filter
p = compile({
  { validator = "deny_keywords", on_fail = "BLOCK", phase = "OUTPUT",
    config = { keywords = "secret" } },
})
d = engine.run(p, "secret stuff", "input", {})
assert(d.action == "allow", "input phase rule should not run")
d = engine.run(p, "secret stuff", "output", {})
assert(d.action == "block", "output phase rule should run")
print(" 7. phase filter:           ok")
 
-- Test 8: validator throws → 500 block
registry.register("__test_throw__", {
  new = function()
    return setmetatable({}, {
      __index = {
        configure = function() return true end,
        validate  = function() error("boom") end,
      }
    })
  end
})
p = compile({ { validator = "__test_throw__", on_fail = "BLOCK" } })
d = engine.run(p, "hi", "input", {})
assert(d.action == "block")
assert(d.status == 500)
registry.reset()
print(" 8. validator throw → 500:  ok")
 
print("=== all engine smoke tests passed ===")