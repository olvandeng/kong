-- kong/plugins/ai-builtin-guardrails/utils/extractor.lua
--
-- Pull text out of an OpenAI-format chat or completion payload. We do
-- this in our own helper rather than reading from kong.ctx.shared.ai_request
-- directly so that:
--
--   1. The validators stay agnostic of where the text came from.
--   2. We get a single place to handle the multimodal case (content arrays
--      with type="text" segments) introduced by gpt-4o / Claude Vision.
--   3. The integration tests can supply a synthetic "request" without
--      booting kong.llm.plugin's full parse-request filter.
 
local _M = {}
 
 
-- Concatenate the textual parts of a single message's `content`.
-- OpenAI accepts both `content = "string"` and
-- `content = [{ type="text", text="..." }, { type="image_url", ... }]`.
local function content_to_text(content)
  if type(content) == "string" then return content end
  if type(content) ~= "table" then return "" end
  local parts = {}
  for _, segment in ipairs(content) do
    if type(segment) == "table" and segment.type == "text" and segment.text then
      parts[#parts + 1] = segment.text
    end
  end
  return table.concat(parts, "\n")
end
 
 
-- Extract input text from a parsed AI request.
--
-- ai_request is the kong.ctx.shared.ai_request struct populated by the
-- shared parse-request filter. text_source is one of:
--   "last_user_content"
--   "concatenate_user_content"
--   "concatenate_all_content"
function _M.extract_input(ai_request, text_source)
  if not ai_request then return "" end
 
  -- llm/v1/completions: single `prompt` field.
  if ai_request.prompt then
    return tostring(ai_request.prompt)
  end
 
  local messages = ai_request.messages
  if type(messages) ~= "table" then return "" end
 
  if text_source == "last_user_content" then
    for i = #messages, 1, -1 do
      local m = messages[i]
      if m and m.role == "user" then
        return content_to_text(m.content)
      end
    end
    return ""
  end
 
  if text_source == "concatenate_user_content" then
    local parts = {}
    for _, m in ipairs(messages) do
      if m.role == "user" then
        parts[#parts + 1] = content_to_text(m.content)
      end
    end
    return table.concat(parts, "\n")
  end
 
  -- concatenate_all_content (and default)
  local parts = {}
  for _, m in ipairs(messages) do
    parts[#parts + 1] = (m.role or "user") .. ": " .. content_to_text(m.content)
  end
  return table.concat(parts, "\n")
end
 
 
-- Extract text from a parsed AI response. The shared `parse-response`
-- filter places the assistant content at ai_response.choices[1].message.content
-- (chat) or ai_response.choices[1].text (completions).
function _M.extract_output(ai_response)
  if type(ai_response) ~= "table" then return "" end
  local choices = ai_response.choices
  if type(choices) ~= "table" or #choices == 0 then return "" end
  local first = choices[1]
  if first.message then
    return content_to_text(first.message.content)
  end
  if first.text then
    return tostring(first.text)
  end
  return ""
end
 
 
-- Inverse of extract_input: write `new_text` back into the parsed
-- ai_request structure. Used by REDACT actions so the upstream LLM
-- sees the cleaned version.
function _M.replace_input(ai_request, new_text, text_source)
  if not ai_request then return end
 
  if ai_request.prompt then
    ai_request.prompt = new_text
    return
  end
 
  local messages = ai_request.messages
  if type(messages) ~= "table" then return end
 
  if text_source == "last_user_content" then
    for i = #messages, 1, -1 do
      local m = messages[i]
      if m and m.role == "user" then
        m.content = new_text
        return
      end
    end
    return
  end
 
  -- For the concatenate_* sources the cleanest behaviour is to collapse
  -- the redacted text into the LAST user message and clear the others.
  -- Operators who care about message-by-message redaction should run a
  -- per-message validator chain (a future enhancement).
  for i = #messages, 1, -1 do
    if messages[i].role == "user" then
      messages[i].content = new_text
      -- Clear earlier user messages so we don't double-up redacted content.
      for j = 1, i - 1 do
        if messages[j].role == "user" then
          messages[j].content = ""
        end
      end
      return
    end
  end
end