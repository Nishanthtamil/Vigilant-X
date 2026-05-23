from pathlib import Path

f = Path("vigilant/analysis/concolic_engine.py")
content = f.read_text()

start_marker = "    def deep_scan("
end_marker = "    def _generate_fuzz_harness("

start_idx = content.find(start_marker)
end_idx = content.find(end_marker)

if start_idx == -1 or end_idx == -1:
    print("Markers not found!")
    exit(1)

new_content = content[:start_idx] + Path("new_deep_scan.py").read_text() + "\n" + content[end_idx:]
f.write_text(new_content)
print("Applied deep_scan successfully.")