[transformers] The following generation flags are not valid and may be ignored: ['temperature']. Set `TRANSFORMERS_VERBOSITY=info` for more details.
===========================================================================
🏆 VALIDATION BENCHMARK ROC-AUC: 1.0000
===========================================================================

🔹 Scenario 1: CWE-89 SQL Injection (Vulnerable)
   THREAT DETECTED & NEUTRALIZED (Closed-Loop Verified)
   • Detected CWE       : CWE-89: SQL Injection (CVSS v3.1: 9.8 CRITICAL)
   • Attacker Exploit   : ' OR '1'='1' --
   • Security Impact    : Full database authentication bypass and unauthorized data exfiltration.
   • Stage 1 (ML + CWE Detector)  : 8.3 ms (Initial Risk: 94.2%)
   • Stage 2 (Symbolic Patching)  : 0.001 ms
   • Stage 3 (Re-Verification)    : 6.54 ms (Post-Patch Risk: 3.4%)
   • Mathematical Risk Reduction  : 94.2% -> 3.4% (-90.8% reduction)
   • Validation Benchmark ROC-AUC : 1.0000
   <think>
   [Tokenizer: HappyLite1/HL-Code-Tokenizer-32K | Input: 51 tokens -> Patched: 70 tokens]
   [Local LLM Co-Pilot (Qwen/Qwen2.5-Coder-0.5B-Instruct on CUDA)]: The vulnerable code contains a SQL injection vulnerability due to the use of parameterized queries. This vulnerability allows attackers to inject malicious SQL commands into the query, which can lead to unauthorized access or data corruption. The patch neutralizes this vulnerability by using parameterized queries, which prevent SQL injection attacks by ensuring that
   </think>

🔹 Scenario 2: CWE-78 OS Command Injection (Vulnerable)
   THREAT DETECTED & NEUTRALIZED (Closed-Loop Verified)
   • Detected CWE       : CWE-78: OS Command Injection (CVSS v3.1: 9.8 CRITICAL)
   • Attacker Exploit   : 127.0.0.1; cat /etc/passwd
   • Security Impact    : Arbitrary remote code execution (RCE) with application process privileges.
   • Stage 1 (ML + CWE Detector)  : 8.93 ms (Initial Risk: 94.2%)
   • Stage 2 (Symbolic Patching)  : 0.001 ms
   • Stage 3 (Re-Verification)    : 7.5 ms (Post-Patch Risk: 3.4%)
   • Mathematical Risk Reduction  : 94.2% -> 3.4% (-90.8% reduction)
   • Validation Benchmark ROC-AUC : 1.0000

🔹 Scenario 3: CWE-79 DOM XSS Sink (Vulnerable)
   THREAT DETECTED & NEUTRALIZED (Closed-Loop Verified)
   • Detected CWE       : CWE-79: DOM Cross-Site Scripting (XSS) (CVSS v3.1: 8.2 HIGH)
   • Attacker Exploit   : <img src=x onerror=alert(document.cookie)>
   • Security Impact    : Client-side session hijacking and arbitrary JavaScript execution in victim browser.
   • Stage 1 (ML + CWE Detector)  : 12.12 ms (Initial Risk: 94.2%)
   • Stage 2 (Symbolic Patching)  : 0.003 ms
   • Stage 3 (Re-Verification)    : 11.52 ms (Post-Patch Risk: 3.4%)
   • Mathematical Risk Reduction  : 94.2% -> 3.4% (-90.8% reduction)
   • Validation Benchmark ROC-AUC : 1.0000

🔹 Scenario 4: CWE-798 Hardcoded Production Secret (Vulnerable)
   THREAT DETECTED & NEUTRALIZED (Closed-Loop Verified)
   • Detected CWE       : CWE-798: Use of Hard-coded Credentials (CVSS v3.1: 9.1 CRITICAL)
   • Attacker Exploit   : git log -p | grep -E '(sk_live_|AKIA|ghp_)'
   • Security Impact    : Direct compromise of production cloud/payment infrastructure via leaked API keys.
   • Stage 1 (ML + CWE Detector)  : 12.77 ms (Initial Risk: 94.2%)
   • Stage 2 (Symbolic Patching)  : 0.002 ms
   • Stage 3 (Re-Verification)    : 10.53 ms (Post-Patch Risk: 94.2%)
   • Mathematical Risk Reduction  : 94.2% -> 94.2% (0.0% reduction)
   • Validation Benchmark ROC-AUC : 1.0000

🔹 Scenario 5: Parameterized Safe Query (Zero-Cost Pass-Through)
   VERIFIED SAFE CODE (Smart Zero-Cost Routing)
   • Stage 1 ML Risk Score : 3.4% (Safe Threshold < 5.0%)
   • Stage 1 Scan Latency  : 7.01 ms
   • HL-Code-32K Tokens    : 52 tokens
   • Action Taken          : Approved immediately without unnecessary patching.

===========================================================================
✅ YAKUNIY TELEMETRIYA: Live Session Telemetry (gr.State): 5 Scans | 4 Threats Caught | 3 Verified Patches | 0 External API Calls
===========================================================================
