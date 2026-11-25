# MAE project instructions

MAE is the project's only supported AI-agent integration, through Codex and its local MCP server.

When asked to analyze a memory image:

1. Use `mae_inspect_image` first, then `mae_analyze_image` for the initial evidence summary.
2. Use the focused MAE MCP extractor that answers the follow-up question. Do not use Volatility as a runtime fallback.
3. Preserve evidence offsets, process IDs, symbol/layout sources, result bounds, statuses, partial counts, and stated limitations in the answer.
4. Treat `incomplete`, `unsupported`, and `not found` according to the extractor's checks. Do not infer absence from an unsupported layout, an incomplete walk, or an exhausted result bound.
5. Do not export recovered artifacts unless the user explicitly requests export. Analysis and extraction are read-only by default.

Explain what the recovered data supports in plain language, and distinguish direct evidence from interpretation.
