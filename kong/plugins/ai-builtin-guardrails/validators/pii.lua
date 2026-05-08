-- kong/plugins/ai-builtin-guardrails/validators/pii.lua
--
-- Built-in PII detection. Supports detection-only ("FLAG"/"BLOCK") or
-- inline rewriting ("REDACT"). Categories shipping out of the box:
--
--   email        : RFC-5322-ish, sufficient for >99% of real addresses
--   phone        : E.164 + common North-American / international formats
--   ssn          : US Social Security Numbers
--   credit_card  : 13-19 digit sequences validated by Luhn checksum
--   ipv4         : standard dotted quad
--   ipv6         : RFC 4291-shaped sequences (no full validation)
--   aws_key_id   : AKIA / ASIA prefixed access key IDs
--   jwt          : three-segment base64url tokens
--
-- The detection is deliberately conservative — false positives on addresses
-- and proper names are very disruptive in chat workflows. Operators who
-- need higher recall should chain a third-party PII service in addition
-- to this plugin.
 
local Base   = require "kong.plugins.ai-builtin-guardrails.validators.base"
local result = require "kong.plugins.ai-builtin-guardrails.engine.result"
 
local M = Base:extend("pii")
 
 
-- Pattern table. Each entry has:
--   pattern  : the ngx.re pattern (PCRE)
--   replace  : the placeholder used during REDACT
--   verify   : optional post-match check (e.g. Luhn for credit cards)
local PATTERNS = {
  email = {
    pattern = [[\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b]],
    replace = "[REDACTED_EMAIL]",
  },
  phone = {
    pattern = [[(\+?\d{1,3}[\s\-\.]?)?\(?\d{3}\)?[\s\-\.]?\d{3}[\s\-\.]?\d{4}\b]],
    replace = "[REDACTED_PHONE]",
  },
  ssn = {
    pattern = [[\b\d{3}-\d{2}-\d{4}\b]],
    replace = "[REDACTED_SSN]",
  },
  credit_card = {
    pattern = [[\b(?:\d[ \-]?){13,19}\b]],
    replace = "[REDACTED_CC]",
    verify  = "luhn",
  },
  ipv4 = {
    pattern = [[\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b]],
    replace = "[REDACTED_IPV4]",
  },
  ipv6 = {
    pattern = [[\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b]],
    replace = "[REDACTED_IPV6]",
  },
  aws_key_id = {
    pattern = [[\b(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}\b]],
    replace = "[REDACTED_AWS_KEY]",
  },
  jwt = {
    pattern = [[\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b]],
    replace = "[REDACTED_JWT]",
  },
}
 
 
-- Luhn checksum: validates that a numeric sequence is a plausible card
-- number. We strip separators first.
local function luhn(s)
  local digits = s:gsub("[%-%s]", "")
  if #digits < 13 or #digits > 19 then return false end
  local sum, alt = 0, false
  for i = #digits, 1, -1 do
    local d = tonumber(digits:sub(i, i))
    if not d then return false end
    if alt then
      d = d * 2
      if d > 9 then d = d - 9 end
    end
    sum = sum + d
    alt = not alt
  end
  return sum % 10 == 0
end
 
 
local VERIFIERS = { luhn = luhn }
 
 
function M:configure(cfg)
  local cats = self:cfg_get(cfg, "categories", nil, "array")
  -- If unset, enable a sensible default set.
  if not cats or #cats == 0 then
    cats = { "email", "phone", "ssn", "credit_card" }
  end
 
  self.replace_token = self:cfg_get(cfg, "redact_with", nil) -- nil = per-category default
 
  self.active = {}
  for _, c in ipairs(cats) do
    if PATTERNS[c] then
      self.active[#self.active + 1] = { name = c, def = PATTERNS[c] }
    else
      return false, "unknown PII category: " .. tostring(c)
    end
  end
  return true
end
 
 
-- Find every match for `pattern` in `text` using ngx.re. Returns list of
-- {from, to, text}. Pure-Lua fallback exists for unit tests.
local function find_all(text, pattern)
  local out = {}
 
  if ngx and ngx.re then
    local iter, err = ngx.re.gmatch(text, pattern, "jo")
    if not iter then
      if err then return nil, err end
      return out
    end
    -- ngx.re.gmatch doesn't expose offsets directly via the iterator on
    -- all OpenResty versions, so we use the lower-level find loop instead.
    out = {}
    local from, to, ferr = 1, nil, nil
    while true do
      from, to, ferr = ngx.re.find(text, pattern, "jo", { pos = (out[#out] and out[#out].to + 1) or 1 })
      if not from or ferr then break end
      out[#out + 1] = { from = from, to = to, text = text:sub(from, to) }
      if to >= #text then break end
    end
    return out
  end
 
  -- Pure-Lua fallback (unit tests). We don't try to be PCRE-faithful here;
  -- we just use a coarse Lua pattern good enough for the most common shapes.
  -- The integration tests exercise the real ngx.re path.
  local lua_fallback = {
    [ [[\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b]] ] =
        "[%w%._%%%+%-]+@[%w%.%-]+%.[%a]+",
    [ [[\b\d{3}-\d{2}-\d{4}\b]] ] = "%d%d%d%-%d%d%-%d%d%d%d",
  }
  local lpat = lua_fallback[pattern]
  if not lpat then return out end
  local pos = 1
  while true do
    local s, e = text:find(lpat, pos)
    if not s then break end
    out[#out + 1] = { from = s, to = e, text = text:sub(s, e) }
    pos = e + 1
  end
  return out
end
 
 
function M:validate(text, _ctx)
  if #self.active == 0 then return result.pass() end
 
  local violations = {}
  local working = text
  local total_redactions = 0
 
  for _, entry in ipairs(self.active) do
    local matches = find_all(working, entry.def.pattern) or {}
    -- Filter by verifier if present.
    if entry.def.verify and VERIFIERS[entry.def.verify] then
      local verifier = VERIFIERS[entry.def.verify]
      local kept = {}
      for _, m in ipairs(matches) do
        if verifier(m.text) then kept[#kept + 1] = m end
      end
      matches = kept
    end
 
    if #matches > 0 then
      violations[#violations + 1] = entry.name
      total_redactions = total_redactions + #matches
 
      -- Always produce a redacted version so the caller can choose to use
      -- it (REDACT on_fail) or discard it (BLOCK).
      local replacement = self.replace_token or entry.def.replace
      -- Replace right-to-left so offsets stay valid.
      for i = #matches, 1, -1 do
        local m = matches[i]
        working = working:sub(1, m.from - 1) .. replacement .. working:sub(m.to + 1)
      end
    end
  end
 
  if #violations > 0 then
    return result.fail("PII detected", {
      category = "pii",
      text     = working,
      metadata = { categories = violations, count = total_redactions },
    })
  end
 
  return result.pass()
end