-- kong/plugins/ai-builtin-guardrails/validators/secrets.lua
--
-- Detect hard-coded secrets in prompts/responses. This is a separate
-- validator from `pii` because the threat model differs: PII detection is
-- about user privacy; secret detection is about credential leakage out of
-- (or into) the LLM. A typical setup runs both, often with different
-- on_fail actions (PII → REDACT, secrets → BLOCK).
--
-- Patterns are taken from common secret-scanner heuristics (truffleHog,
-- gitleaks). We err on conservative side; high-FP patterns are excluded.
 
local Base   = require "kong.plugins.ai-builtin-guardrails.validators.base"
local result = require "kong.plugins.ai-builtin-guardrails.engine.result"
 
local M = Base:extend("secrets")
 
 
local DEFAULT_PATTERNS = {
  -- Cloud provider keys
  { name = "aws_access_key",     pattern = [==[\b(AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}\b]==] },
  { name = "aws_secret_key",     pattern = [==[(?i)aws.{0,20}?(?:secret|access)?.{0,20}?['"][0-9a-zA-Z\/+]{40}['"]==] },
  { name = "gcp_api_key",        pattern = [==[\bAIza[0-9A-Za-z\-_]{35}\b]==] },
  { name = "azure_storage_key",  pattern = [==[\bDefaultEndpointsProtocol=https;AccountName=]==] },
 
  -- Source-control & CI tokens
  { name = "github_pat",         pattern = [==[\bghp_[A-Za-z0-9]{36,}\b]==] },
  { name = "github_oauth",       pattern = [==[\bgho_[A-Za-z0-9]{36,}\b]==] },
  { name = "gitlab_pat",         pattern = [==[\bglpat-[A-Za-z0-9_\-]{20,}\b]==] },
 
  -- LLM / SaaS API keys
  { name = "openai_key",         pattern = [==[\bsk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}\b]==] },
  { name = "openai_key_loose",   pattern = [==[\bsk-(?:proj-)?[A-Za-z0-9_\-]{40,}\b]==] },
  { name = "anthropic_key",      pattern = [==[\bsk-ant-(?:api03-)?[A-Za-z0-9_\-]{80,}\b]==] },
  { name = "stripe_live",        pattern = [==[\bsk_live_[A-Za-z0-9]{24,}\b]==] },
  { name = "slack_token",        pattern = [==[\bxox[bpoa]-[A-Za-z0-9\-]{10,}\b]==] },
 
  -- Crypto
  { name = "private_key_pem",    pattern = [==[-----BEGIN (?:RSA|EC|OPENSSH|PGP|DSA|ENCRYPTED) PRIVATE KEY-----]==] },
 
  -- Generic
  { name = "jwt",                pattern = [==[\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b]==] },
}
 
 
function M:configure(cfg)
  -- Allow operators to disable specific built-in pattern names…
  local exclude = self:cfg_get(cfg, "exclude", {}, "array") or {}
  local exclude_set = {}
  for _, n in ipairs(exclude) do exclude_set[n] = true end
 
  -- …and add their own (raw regexes, given a stable name for telemetry).
  local extra = self:cfg_get(cfg, "extra_patterns", {}, "array") or {}
 
  self.patterns = {}
  for _, p in ipairs(DEFAULT_PATTERNS) do
    if not exclude_set[p.name] then
      self.patterns[#self.patterns + 1] = p
    end
  end
  for i, raw in ipairs(extra) do
    self.patterns[#self.patterns + 1] = {
      name = "custom_" .. i,
      pattern = raw,
    }
  end
 
  self.replace_token = self:cfg_get(cfg, "redact_with", "[REDACTED_SECRET]")
  return true
end
 
 
function M:validate(text, _ctx)
  if #self.patterns == 0 then return result.pass() end
 
  local hits = {}
  local working = text
 
  for _, p in ipairs(self.patterns) do
    if ngx and ngx.re then
      -- Loop find() to enumerate every occurrence.
      local pos = 1
      while pos <= #working do
        local from, to = ngx.re.find(working, p.pattern, "jo", { pos = pos })
        if not from then break end
        hits[#hits + 1] = { name = p.name, from = from, to = to }
        pos = to + 1
      end
    end
  end
 
  if #hits == 0 then return result.pass() end
 
  -- Build a redacted version so callers using REDACT can fall back to it.
  -- Replace right-to-left to keep offsets valid.
  table.sort(hits, function(a, b) return a.from < b.from end)
  local out = {}
  local cursor = 1
  for _, h in ipairs(hits) do
    if h.from > cursor then
      out[#out + 1] = working:sub(cursor, h.from - 1)
    end
    out[#out + 1] = self.replace_token
    cursor = h.to + 1
  end
  if cursor <= #working then
    out[#out + 1] = working:sub(cursor)
  end
 
  local kinds = {}
  for _, h in ipairs(hits) do kinds[#kinds + 1] = h.name end
 
  return result.fail("secret detected", {
    category = "secrets",
    text     = table.concat(out),
    metadata = { kinds = kinds, count = #hits },
  })
end