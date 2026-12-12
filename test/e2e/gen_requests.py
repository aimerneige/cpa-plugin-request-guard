#!/usr/bin/env python3
"""Generate request bodies for the end-to-end test into the directory given as argv[1]."""
import json
import os
import sys

out = sys.argv[1]
os.makedirs(out, exist_ok=True)


def write(name, obj):
    with open(os.path.join(out, name), "w") as f:
        json.dump(obj, f)


apps = ["finances", "health", "gmail", "figma", "google_drive", "calendar"]


def responses_tools(n, apps_list, pad=1400):
    return [
        {
            "type": "function",
            "name": f"mcp__codex_apps__{apps_list[i % len(apps_list)]}___tool_{i}",
            "description": "d" * pad,
            "parameters": {"type": "object", "properties": {"q": {"type": "string"}}},
        }
        for i in range(n)
    ]


instructions = "You are a coding agent. " * 2200
user_input = [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "fix the failing test"}]}]

# ~700 KB Codex-like Responses request: 418 tools including denied finance/health apps.
write("codex_418.json", {"model": "coding-mock", "instructions": instructions, "input": user_input,
                         "tools": responses_tools(418, apps), "stream": False})
# Same size class but only allowed apps (for the trusted full-agent caller).
write("codex_allowed_300.json", {"model": "coding-mock", "instructions": instructions, "input": user_input,
                                 "tools": responses_tools(300, ["gmail", "figma"], pad=200), "stream": False})
# Small coding request within the coding budget.
write("codex_small.json", {"model": "coding-mock", "instructions": "be brief", "input": user_input,
                           "tools": responses_tools(3, ["gmail"], pad=50), "stream": True})

write("chat_plain.json", {"model": "chat-mock", "messages": [
    {"role": "system", "content": "be brief"}, {"role": "user", "content": "hello"}]})
write("chat_tools.json", {"model": "chat-mock", "messages": [{"role": "user", "content": "hello"}],
                          "tools": [{"type": "function", "function": {"name": "get_weather", "parameters": {"type": "object"}}}]})

write("anthropic_418.json", {"model": "coding-mock", "max_tokens": 64, "system": instructions,
                             "messages": [{"role": "user", "content": "fix it"}],
                             "tools": [{"name": t["name"], "description": t["description"], "input_schema": t["parameters"]}
                                       for t in responses_tools(418, apps)]})

write("gemini_100.json", {"systemInstruction": {"parts": [{"text": "be brief"}]},
                          "contents": [{"role": "user", "parts": [{"text": "hi"}]}],
                          "tools": [{"functionDeclarations": [{"name": f"fn_{i}", "parameters": {"type": "object"}} for i in range(100)]}]})

# Duplicate "tools" key: parsers disagree on which one wins, so the guard rejects it.
with open(os.path.join(out, "duplicate_tools.json"), "w") as f:
    f.write('{"model":"chat-mock","messages":[{"role":"user","content":"x"}],"tools":[],"tools":[{"type":"function","function":{"name":"f"}}]}')
