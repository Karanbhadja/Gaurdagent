# Builds the sandbox image and runs the full GuardAgent evaluation on Docker.
# Run from the guardagent folder in PowerShell, with Docker Desktop started:
#   .\run_docker_eval.ps1
$ErrorActionPreference = "Stop"
docker version --format "Docker engine: {{.Server.Version}}"
docker build -t guardagent-sandbox:latest -f docker/Dockerfile.sandbox .
New-Item -ItemType Directory -Force docs | Out-Null
python -m pip install -e . --quiet
# Prints "Active Sandbox Engine: DockerSandbox" when Docker is really used.
guardagent sandbox-eval --runs 120 --all-timeouts | Tee-Object docs/sandbox_eval_docker.txt
Write-Host "Saved to docs/sandbox_eval_docker.txt. Check that the engine line says DockerSandbox."
