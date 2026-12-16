# Security policy

DualGate Lab is a teaching and self-assessment project for applications you own
or are explicitly authorized to test.

- The built-in `/lab/*` routes are **intentionally insecure**. They are for
  local practice only. Mount them on a loopback listener and never expose them
  to the internet or an untrusted network.
- The scanner defaults to loopback destinations. Private-network mode is an
  explicit opt-in intended for isolated lab networks. Public origins are denied
  unless an operator explicitly adds that exact origin; link-local/metadata,
  credential-bearing URLs, and loopback/private destinations in redirect chains
  remain subject to the same scope checks.
- Do not paste real production session cookies into the console. Use disposable
  lab accounts and test data.

If you believe you found a vulnerability in the scanner or server itself,
please report it privately through GitHub Security Advisories on the repository.
Include reproduction steps and keep test traffic on your own machine. Do not
include real secrets or other people's data in a report.
