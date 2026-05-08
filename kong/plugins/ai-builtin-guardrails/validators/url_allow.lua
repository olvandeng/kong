-- kong/plugins/ai-builtin-guardrails/validators/url_allow.lua
--
-- Constrain which URLs may appear in input or output. Common use cases:
--   * OUTPUT: prevent the model from emitting malicious / off-domain links
--   * INPUT : prevent users from instructing the model to fetch arbitrary URLs
--
-- Configuration:
--   allow_domains : if non-empty, every URL must have a host in this list
--   deny_domains  : URLs to a host in this list are always blocked
--   require_https : reject http:// URLs (default false)
 
local Base   = require "kong.plugins.ai-builtin-guardrails.validators.base"
local result = require "kong.plugins.ai-builtin-guardrails.engine.result"
 
local M = Base:extend("url_allow")
 
 
-- Lazy regex for URL extraction. Conservative on TLDs (≥2 chars).
local URL_PATTERN = [==[\bhttps?://([A-Za-z0-9._\-]+)(?::\d+)?(?:/[^\s\)\]]*)?]==]
 
 
function M:configure(cfg)
  local function normalize_list(list)
    local out = {}
    for _, d in ipairs(list or {}) do
      out[#out + 1] = d:lower()
    end
    return out
  end
 
  self.allow = normalize_list(self:cfg_get(cfg, "allow_domains", {}, "array"))
  self.deny  = normalize_list(self:cfg_get(cfg, "deny_domains",  {}, "array"))
  self.require_https = self:cfg_get(cfg, "require_https", false, "boolean")
  return true
end
 
 
-- Does `host` match `domain`? domain may be exact (`api.example.com`) or
-- a wildcard (`*.example.com` or simply `example.com` matching all subs).
local function host_matches(host, domain)
  host = host:lower()
  if host == domain then return true end
  if domain:sub(1, 2) == "*." then
    domain = domain:sub(3)
    return host == domain or host:sub(-(#domain + 1)) == "." .. domain
  end
  -- Treat bare domains as suffix matches for ergonomics.
  return host == domain or host:sub(-(#domain + 1)) == "." .. domain
end
 
 
local function in_list(host, list)
  for _, d in ipairs(list) do
    if host_matches(host, d) then return true end
  end
  return false
end
 
 
function M:validate(text, _ctx)
  local urls = {}
 
  if ngx and ngx.re then
    local pos = 1
    while pos <= #text do
      local from, to, caps = ngx.re.find(text, URL_PATTERN, "jo", { pos = pos })
      if not from then break end
      -- Capture group 1 is the host.
      local host
      local m = ngx.re.match(text:sub(from, to), URL_PATTERN, "jo")
      if m and m[1] then host = m[1] end
      if host then
        urls[#urls + 1] = { host = host, full = text:sub(from, to) }
      end
      pos = to + 1
    end
  else
    -- Pure-Lua fallback for unit tests.
    for url in text:gmatch("https?://[%w%-_%.]+[/%w%-%._~:?#%[%]@!$&'()*+,;=%%]*") do
      local host = url:match("^https?://([%w%-_%.]+)")
      if host then urls[#urls + 1] = { host = host, full = url } end
    end
  end
 
  for _, u in ipairs(urls) do
    if self.require_https and u.full:sub(1, 5) == "http:" then
      return result.fail("non-HTTPS URL", {
        category = "url.insecure",
        metadata = { url = u.full },
      })
    end
    if #self.deny > 0 and in_list(u.host, self.deny) then
      return result.fail("URL host is in deny list", {
        category = "url.deny",
        metadata = { host = u.host, url = u.full },
      })
    end
    if #self.allow > 0 and not in_list(u.host, self.allow) then
      return result.fail("URL host is not in allow list", {
        category = "url.not_allowed",
        metadata = { host = u.host, url = u.full },
      })
    end
  end
 
  return result.pass()
end