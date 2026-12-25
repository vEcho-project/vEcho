# vEcho

This repository contains the code implementation of vEcho.

## Repository Layout

- `scaner/`: code for the vEcho scan stage. It reads a target project and prepares security-relevant findings for later review.
- `judge/`: code for the vEcho judge stage. It reviews findings from the scan stage and records review outcomes.
- `memory/`: code for the shared memory service. It stores and retrieves project knowledge used across the workflow.
- `Result/`: Includes result files from vEcho and IRIS, information on known vulnerabilities outside of the benchmark, details on reported and assigned CVEs discovered by vEcho, benchmark project information, and remediation details.
