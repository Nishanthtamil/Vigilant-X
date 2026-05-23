from pathlib import Path

f = Path("vigilant/analysis/concolic_engine.py")
content = f.read_text()

start_marker = "        def deep_scan("
end_marker = "    def _generate_fuzz_harness("

start_idx = content.find(start_marker)
if start_idx == -1:
    start_idx = content.find("    def deep_scan(")
if start_idx == -1:
    start_idx = content.find("def deep_scan(")

end_idx = content.find(end_marker)

# Get new deep scan content and strip leading 4 spaces from every line
new_lines = []
for line in Path("new_deep_scan.py").read_text().split("\n"):
    if line.startswith("    "):
        new_lines.append(line[4:])
    else:
        new_lines.append(line)

new_content = content[:start_idx] + "\n".join(new_lines) + content[end_idx:]
f.write_text(new_content)
print("Fixed concolic engine indentation")
