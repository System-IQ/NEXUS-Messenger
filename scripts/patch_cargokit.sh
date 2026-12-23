#!/bin/bash
set -e

PLUGIN="rust_builder/cargokit/gradle/plugin.gradle"

if [ ! -f "$PLUGIN" ]; then
  echo "ERROR: $PLUGIN not found"
  exit 1
fi

echo "=== Before patch ==="
head -25 "$PLUGIN"
echo "..."
grep -nE "project\.exec|cargokitExec|execOperations|ExecOperations" "$PLUGIN" || true

# 1. Undo old broken patches (if any)
sed -i 's/cargokitExec(project) {/execOperations.exec {/g' "$PLUGIN"
sed -i '/^def cargokitExec = /d' "$PLUGIN"

# 2. Replace remaining project.exec with execOperations.exec
sed -i 's/project\.exec {/execOperations.exec {/g' "$PLUGIN"

# 3. Add import at top if missing
if ! grep -q "^import org.gradle.process.ExecOperations" "$PLUGIN"; then
  sed -i '1i import org.gradle.process.ExecOperations' "$PLUGIN"
fi

# 4. Ensure class is abstract
sed -i 's/^class CargoKitBuildTask extends DefaultTask/abstract class CargoKitBuildTask extends DefaultTask/' "$PLUGIN"

# 5. Add @Inject method after class declaration if missing
if ! grep -q "getExecOperations" "$PLUGIN"; then
  sed -i '/^abstract class CargoKitBuildTask extends DefaultTask.*{$/a\    @Inject abstract ExecOperations getExecOperations()' "$PLUGIN"
fi

echo "=== After patch ==="
head -25 "$PLUGIN"
echo "..."
grep -nE "execOperations\.exec|@Inject|import org.gradle.process" "$PLUGIN" || true
echo "=== Patch done ==="
