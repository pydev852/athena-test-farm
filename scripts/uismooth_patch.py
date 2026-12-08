#!/usr/bin/env python3
"""Measurement-only changes to an Athena checkout, for ui-smooth builds (never part of Athena itself).

usage: uismooth_patch.py ATHENA_DIR [--trace]

- MainActivity (both flavors): reportFullyDrawn() where the splash screen is removed because the app list has been
  drawn, so ActivityTaskManager logs "Fully drawn" = time to the drawn list.
- AndroidManifest: <profileable android:shell="true"/>, so simpleperf/perfetto can sample the release build.
- app/build.gradle.kts: Compose compiler reports and metrics in app/build/compose_compiler.
- --trace: also androidx.compose.runtime:runtime-tracing (composition sections in system traces); timing builds don't use it.
"""
import re, sys

d = sys.argv[1]
trace = "--trace" in sys.argv

for fl in ("playstore", "fdroid"):
    p = f"{d}/app/src/{fl}/java/com/kin/athena/presentation/MainActivity.kt"
    s = open(p).read()
    m = re.search(r"if \(homeViewModel\.listDrawn\.value\) removeSplash\(by = \"list\"\)", s)
    assert m, p
    s = s[:m.start()] + 'if (homeViewModel.listDrawn.value) { removeSplash(by = "list"); reportFullyDrawn() }' + s[m.end():]
    open(p, "w").write(s)

m = f"{d}/app/src/main/AndroidManifest.xml"
s = open(m).read()
s, n = re.subn(r"(<application\b[^>]*?>)", r'\1\n        <profileable android:shell="true" />', s, count=1, flags=re.S)
assert n == 1
open(m, "w").write(s)

g = f"{d}/app/build.gradle.kts"
s = open(g).read()
s += ('\ncomposeCompiler {\n    reportsDestination = layout.buildDirectory.dir("compose_compiler")\n'
      '    metricsDestination = layout.buildDirectory.dir("compose_compiler")\n}\n')
if trace:
    s = s.replace("dependencies {", 'dependencies {\n    implementation("androidx.compose.runtime:runtime-tracing:1.10.0")', 1)
open(g, "w").write(s)
print("patched", d, "trace" if trace else "")
