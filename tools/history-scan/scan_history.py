import subprocess, tempfile, pathlib, os, sys, tarfile, io, json
repo = pathlib.Path.home()/"workspace/10000-agents-ek-cloud/wave20/push-gharbase/repo"
outdir = pathlib.Path.home()/"workspace/10000-agents-ek-cloud/wave31/task246-history-scan"
scanner = repo/"tools/scanner.py"
def run(cmd, cwd=repo):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
commits = run(["git","rev-list","--all","--reverse"]).stdout.split()
results=[]
for sha in commits:
    meta = run(["git","log","-1","--format=%h%x09%an%x09%ae%x09%cn%x09%ce%x09%ad%x09%s","--date=iso",sha]).stdout.strip()
    files = run(["git","ls-tree","-r","--name-only",sha]).stdout.splitlines()
    with tempfile.TemporaryDirectory(prefix="gharbase-hist-") as td:
        # git archive = tracked files only, no .git (CI tracked-file method)
        arc = subprocess.run(["git","archive",sha], cwd=repo, capture_output=True)
        if arc.returncode!=0:
            results.append({"sha":sha,"meta":meta,"files":len(files),"exit":2,"output":arc.stderr.decode()[:500]}); continue
        with tarfile.open(fileobj=io.BytesIO(arc.stdout)) as tf:
            tf.extractall(td, filter="data")
        scan = subprocess.run([sys.executable, str(scanner), "--no-exemptions", td], capture_output=True, text=True)
        output = (scan.stdout+scan.stderr).strip()
        # normalise temp path
        output = output.replace(td, "<tree>")
        results.append({"sha":sha,"meta":meta,"files":len(files),"exit":scan.returncode,"output":output})
        print(f"{sha[:7]} files={len(files)} exit={scan.returncode} {output.splitlines()[-1] if output else ''}")
(outdir/"scan-results.json").write_text(json.dumps(results,indent=2)+"\n")
fails=[r for r in results if r["exit"]!=0]
print(f"TOTAL {len(results)} commits, clean {len(results)-len(fails)}, failed {len(fails)}")
# commit messages scan (subject+body only, author lines excluded by format)
msgs = run(["git","log","--all","--format=%B%x1e"]).stdout
with tempfile.TemporaryDirectory() as td:
    p=pathlib.Path(td)/"messages.txt"; p.write_text(msgs)
    scan=subprocess.run([sys.executable,str(scanner),"--no-exemptions",str(p)],capture_output=True,text=True)
    print("commit-messages exit",scan.returncode,(scan.stdout+scan.stderr).strip().replace(str(p),"messages.txt"))
    (outdir/"commit-messages-scan.txt").write_text(f"exit={scan.returncode}\n"+(scan.stdout+scan.stderr).replace(str(p),"messages.txt"))
