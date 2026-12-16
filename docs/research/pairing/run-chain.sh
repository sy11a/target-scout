#!/bin/sh
# pairing chain (generic, sy11a_targetScout): GLM deep dive -> Opus devil's advocate -> final.md
# Inputs in cwd: q.txt (the research question), angle.txt (attack angles for the devil),
# topic.txt (one-line topic for the completion toast).
# Step 1 rides the zai subscription (glm-5.4 medium, no subagents, flash fallback);
# step 2 rides the Claude Code subscription (opus) per the 2026-12-13 subscription-first rule.
D="$(dirname "$0")"
cd "$D" || exit 1
TOPIC="$(cat topic.txt 2>/dev/null || echo 'pairing chain')"

echo "step1 glm started $(date +%T)" > STATUS

timeout 2400 ~/.opencode/bin/opencode run -m "zai-coding-plan/glm-5.4#medium" --auto \
  "IMPORTANT: do NOT spawn subagents or delegate. Do all research yourself. $(cat q.txt)" \
  > glm.md 2> glm.err
rc1=$?
echo "step1 glm rc=$rc1 size=$(wc -c < glm.md) $(date +%T)" >> STATUS

# failed = empty OR an opencode help/error page instead of research
if [ ! -s glm.md ] || head -1 glm.md | grep -q "^DESCRIPTION"; then
  echo "step1 FAILED (empty or error page), trying glm-5.3-flash fallback $(date +%T)" >> STATUS
  timeout 2400 ~/.opencode/bin/opencode run -m "zai-coding-plan/glm-5.3-flash" --auto "$(cat q.txt)" > glm.md 2> glm.err
  rc1=$?
  echo "step1-flash rc=$rc1 size=$(wc -c < glm.md) $(date +%T)" >> STATUS
fi

{
  echo "You are the devil's advocate and the final synthesizer."
  echo "Below is a QUESTION and an ANALYSIS produced by another model (GLM)."
  echo "Part 1 - ATTACK the analysis: verify its load-bearing claims with WebSearch/WebFetch;"
  echo "find the strongest counter-arguments. Attack angles (hit each one):"
  cat angle.txt
  echo "Name what the analysis ignored or overstated."
  echo "Part 2 - Write the FINAL ANSWER for the operator: decision-grade, under 700 words,"
  echo "structured as: verdict, the 5-7 strongest SURVIVING recommendations, the strongest surviving"
  echo "counter-argument, and what evidence would flip the verdict."
  echo "English. Mark unverified claims."
  echo ""
  echo "## QUESTION"
  cat q.txt
  echo ""
  echo "## ANALYSIS (GLM)"
  cat glm.md
} > devil.txt

echo "step2 opus started $(date +%T)" >> STATUS
timeout 3000 ~/.local/bin/claude --model opus -p "$(cat devil.txt)" \
  --permission-mode default --allowedTools "WebSearch" "WebFetch" \
  > final.md 2> opus.err
rc2=$?
echo "step2 opus rc=$rc2 size=$(wc -c < final.md) $(date +%T)" >> STATUS

notify-send -u critical -t 0 "$TOPIC готова" "glm rc=$rc1 / opus rc=$rc2 — вернись в сессию sy11a_targetScout."
echo "done $(date +%T)" >> STATUS
