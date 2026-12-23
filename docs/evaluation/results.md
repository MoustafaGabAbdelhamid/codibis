# Evaluation results

Made by `python tests/evaluate.py --write`.

## The honest comparison: first contact with unseen code

Codibis was improved after each blind set, and the other tools were not. So this table uses the saved first run of Codibis. The tables further down show the current version.

| Test set    | Files  | Tool                  | Found    | False alarms | Precision | Recall |
|-------------|--------|-----------------------|----------|--------------|-----------|--------|
| blind set 1 | Python | Codibis, first run | 88 of 95 | 1            | 98.9%     | 92.6%  |
| blind set 1 | Python | Bandit                | 56 of 95 | 22           | 71.8%     | 58.9%  |
| blind set 1 | C      | Codibis, first run | 48 of 49 | 5            | 90.6%     | 98.0%  |
| blind set 1 | C      | Flawfinder            | 36 of 49 | 20           | 64.3%     | 73.5%  |
| blind set 2 | Python | Codibis, first run | 44 of 56 | 9            | 83.0%     | 78.6%  |
| blind set 2 | Python | Bandit                | 30 of 56 | 11           | 73.2%     | 53.6%  |
| blind set 2 | C      | Codibis, first run | 27 of 31 | 1            | 96.4%     | 87.1%  |
| blind set 2 | C      | Flawfinder            | 23 of 31 | 14           | 62.2%     | 74.2%  |
| blind set 3 | Python | Codibis, first run | 50 of 58 | 2            | 96.2%     | 86.2%  |
| blind set 3 | Python | Bandit                | 30 of 58 | 12           | 71.4%     | 51.7%  |
| blind set 3 | C      | Codibis, first run | 24 of 26 | 0            | 100.0%    | 92.3%  |
| blind set 3 | C      | Flawfinder            | 19 of 26 | 9            | 67.9%     | 73.1%  |

All first runs together: precision 94.0%, recall 89.2%.

## own samples

82 files, 94 vulnerable places.

| Rule           | Problem                   | Found | Missed | False alarms | Precision | Recall | F1     |
|----------------|---------------------------|-------|--------|--------------|-----------|--------|--------|
| C-BOF-001      | Buffer Overflow           | 15    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-CMDI-001     | OS Command Injection      | 6     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-CMDI-001    | OS Command Injection      | 10    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-CODEI-001   | Code Injection            | 6     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-DESER-001   | Insecure Deserialization  | 6     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-SQLI-001    | SQL Injection             | 10    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| ALL-SECRET-001 | Hardcoded Credentials     | 11    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-FMT-001      | Format String             | 5     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-PATH-001    | Path Traversal            | 8     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-XSS-001     | Cross-Site Scripting      | 5     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| ALL-CRYPTO-001 | Weak Cryptography         | 8     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-VALID-001   | Improper Input Validation | 4     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| All            |                           | 94    | 0      | 0            | 100.0%    | 100.0% | 100.0% |

### Python files: Codibis and Bandit

| Problem                    | Codibis found | Codibis false alarms | Bandit found | Bandit false alarms |
|----------------------------|------------------|-------------------------|--------------|---------------------|
| OS Command Injection       | 10 of 10         | 0                       | 8 of 10      | 6                   |
| Code Injection             | 6 of 6           | 0                       | 5 of 6       | 2                   |
| Insecure Deserialization   | 6 of 6           | 0                       | 6 of 6       | 2                   |
| SQL Injection              | 10 of 10         | 0                       | 8 of 10      | 7                   |
| Hardcoded Credentials      | 6 of 6           | 0                       | 2 of 6       | 8                   |
| Path Traversal             | 8 of 8           | 0                       | 0 of 8       | 0                   |
| Cross-Site Scripting       | 5 of 5           | 0                       | 1 of 5       | 1                   |
| Weak Cryptography          | 5 of 5           | 0                       | 4 of 5       | 2                   |
| Improper Input Validation  | 4 of 4           | 0                       | 0 of 4       | 0                   |
| All                        | 60 of 60         | 0                       | 34 of 60     | 28                  |
| Only what Bandit looks for | 48 of 48         | 0                       | 34 of 48     | 28                  |

Bandit: precision 54.8%, recall 56.7%. Codibis on the same files: precision 100.0%, recall 100.0%.

### C files: Codibis and Flawfinder

| Problem                        | Codibis found | Codibis false alarms | Flawfinder found | Flawfinder false alarms |
|--------------------------------|------------------|-------------------------|------------------|-------------------------|
| Buffer Overflow                | 15 of 15         | 0                       | 14 of 15         | 17                      |
| OS Command Injection           | 6 of 6           | 0                       | 6 of 6           | 7                       |
| Hardcoded Credentials          | 5 of 5           | 0                       | 0 of 5           | 0                       |
| Format String                  | 5 of 5           | 0                       | 5 of 5           | 6                       |
| Weak Cryptography              | 3 of 3           | 0                       | 0 of 3           | 0                       |
| All                            | 34 of 34         | 0                       | 25 of 34         | 30                      |
| Only what Flawfinder looks for | 29 of 29         | 0                       | 25 of 29         | 30                      |

Flawfinder: precision 45.5%, recall 73.5%. Codibis on the same files: precision 100.0%, recall 100.0%.

## blind set 1

50 files, 144 vulnerable places, 169 labelled safe look-alikes.

**First run, before anything was changed:** precision 95.8%, recall 94.4%, F1 95.1%.

Now:

| Rule           | Problem                   | Found | Missed | False alarms | Precision | Recall | F1     |
|----------------|---------------------------|-------|--------|--------------|-----------|--------|--------|
| C-BOF-001      | Buffer Overflow           | 20    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-CMDI-001     | OS Command Injection      | 9     | 0      | 1            | 90.0%     | 100.0% | 94.7%  |
| PY-CMDI-001    | OS Command Injection      | 11    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-CODEI-001   | Code Injection            | 9     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-DESER-001   | Insecure Deserialization  | 10    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-SQLI-001    | SQL Injection             | 12    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| ALL-SECRET-001 | Hardcoded Credentials     | 11    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-FMT-001      | Format String             | 8     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-PATH-001    | Path Traversal            | 15    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-XSS-001     | Cross-Site Scripting      | 12    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| ALL-CRYPTO-001 | Weak Cryptography         | 17    | 1      | 0            | 100.0%    | 94.4%  | 97.1%  |
| PY-VALID-001   | Improper Input Validation | 6     | 3      | 0            | 100.0%    | 66.7%  | 80.0%  |
| All            |                           | 140   | 4      | 1            | 99.3%     | 97.2%  | 98.2%  |

### Python files: Codibis and Bandit

| Problem                    | Codibis found | Codibis false alarms | Bandit found | Bandit false alarms |
|----------------------------|------------------|-------------------------|--------------|---------------------|
| OS Command Injection       | 11 of 11         | 0                       | 11 of 11     | 3                   |
| Code Injection             | 9 of 9           | 0                       | 9 of 9       | 2                   |
| Insecure Deserialization   | 10 of 10         | 0                       | 10 of 10     | 2                   |
| SQL Injection              | 12 of 12         | 0                       | 9 of 12      | 8                   |
| Hardcoded Credentials      | 6 of 6           | 0                       | 6 of 6       | 2                   |
| Path Traversal             | 15 of 15         | 0                       | 0 of 15      | 0                   |
| Cross-Site Scripting       | 12 of 12         | 0                       | 2 of 12      | 3                   |
| Weak Cryptography          | 10 of 11         | 0                       | 9 of 11      | 2                   |
| Improper Input Validation  | 6 of 9           | 0                       | 0 of 9       | 0                   |
| All                        | 91 of 95         | 0                       | 56 of 95     | 22                  |
| Only what Bandit looks for | 70 of 71         | 0                       | 56 of 71     | 22                  |

Bandit: precision 71.8%, recall 58.9%. Codibis on the same files: precision 100.0%, recall 95.8%.

### C files: Codibis and Flawfinder

| Problem                        | Codibis found | Codibis false alarms | Flawfinder found | Flawfinder false alarms |
|--------------------------------|------------------|-------------------------|------------------|-------------------------|
| Buffer Overflow                | 20 of 20         | 0                       | 19 of 20         | 15                      |
| OS Command Injection           | 9 of 9           | 1                       | 9 of 9           | 2                       |
| Hardcoded Credentials          | 5 of 5           | 0                       | 0 of 5           | 0                       |
| Format String                  | 8 of 8           | 0                       | 8 of 8           | 3                       |
| Weak Cryptography              | 7 of 7           | 0                       | 0 of 7           | 0                       |
| All                            | 49 of 49         | 1                       | 36 of 49         | 20                      |
| Only what Flawfinder looks for | 44 of 44         | 1                       | 36 of 44         | 20                      |

Flawfinder: precision 64.3%, recall 73.5%. Codibis on the same files: precision 98.0%, recall 100.0%.

## blind set 2

34 files, 87 vulnerable places, 105 labelled safe look-alikes.

**First run, before anything was changed:** precision 87.7%, recall 81.6%, F1 84.5%.

Now:

| Rule           | Problem                   | Found | Missed | False alarms | Precision | Recall | F1     |
|----------------|---------------------------|-------|--------|--------------|-----------|--------|--------|
| C-BOF-001      | Buffer Overflow           | 13    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-CMDI-001     | OS Command Injection      | 5     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-CMDI-001    | OS Command Injection      | 8     | 0      | 1            | 88.9%     | 100.0% | 94.1%  |
| PY-CODEI-001   | Code Injection            | 4     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-DESER-001   | Insecure Deserialization  | 4     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-SQLI-001    | SQL Injection             | 8     | 1      | 0            | 100.0%    | 88.9%  | 94.1%  |
| ALL-SECRET-001 | Hardcoded Credentials     | 7     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-FMT-001      | Format String             | 6     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-PATH-001    | Path Traversal            | 8     | 1      | 0            | 100.0%    | 88.9%  | 94.1%  |
| PY-XSS-001     | Cross-Site Scripting      | 9     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| ALL-CRYPTO-001 | Weak Cryptography         | 8     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-VALID-001   | Improper Input Validation | 4     | 1      | 0            | 100.0%    | 80.0%  | 88.9%  |
| All            |                           | 84    | 3      | 1            | 98.8%     | 96.6%  | 97.7%  |

### Python files: Codibis and Bandit

| Problem                    | Codibis found | Codibis false alarms | Bandit found | Bandit false alarms |
|----------------------------|------------------|-------------------------|--------------|---------------------|
| OS Command Injection       | 8 of 8           | 1                       | 5 of 8       | 3                   |
| Code Injection             | 4 of 4           | 0                       | 4 of 4       | 2                   |
| Insecure Deserialization   | 4 of 4           | 0                       | 4 of 4       | 1                   |
| SQL Injection              | 8 of 9           | 0                       | 8 of 9       | 4                   |
| Hardcoded Credentials      | 4 of 4           | 0                       | 3 of 4       | 1                   |
| Path Traversal             | 8 of 9           | 0                       | 0 of 9       | 0                   |
| Cross-Site Scripting       | 9 of 9           | 0                       | 2 of 9       | 0                   |
| Weak Cryptography          | 4 of 4           | 0                       | 4 of 4       | 0                   |
| Improper Input Validation  | 4 of 5           | 0                       | 0 of 5       | 0                   |
| All                        | 53 of 56         | 1                       | 30 of 56     | 11                  |
| Only what Bandit looks for | 41 of 42         | 1                       | 30 of 42     | 11                  |

Bandit: precision 73.2%, recall 53.6%. Codibis on the same files: precision 98.1%, recall 94.6%.

### C files: Codibis and Flawfinder

| Problem                        | Codibis found | Codibis false alarms | Flawfinder found | Flawfinder false alarms |
|--------------------------------|------------------|-------------------------|------------------|-------------------------|
| Buffer Overflow                | 13 of 13         | 0                       | 11 of 13         | 11                      |
| OS Command Injection           | 5 of 5           | 0                       | 5 of 5           | 3                       |
| Hardcoded Credentials          | 3 of 3           | 0                       | 0 of 3           | 0                       |
| Format String                  | 6 of 6           | 0                       | 6 of 6           | 0                       |
| Weak Cryptography              | 4 of 4           | 0                       | 1 of 4           | 0                       |
| All                            | 31 of 31         | 0                       | 23 of 31         | 14                      |
| Only what Flawfinder looks for | 28 of 28         | 0                       | 23 of 28         | 14                      |

Flawfinder: precision 62.2%, recall 74.2%. Codibis on the same files: precision 100.0%, recall 100.0%.

## blind set 3

30 files, 84 vulnerable places, 118 labelled safe look-alikes.

**First run, before anything was changed:** precision 97.4%, recall 88.1%, F1 92.5%.

Now:

| Rule           | Problem                   | Found | Missed | False alarms | Precision | Recall | F1     |
|----------------|---------------------------|-------|--------|--------------|-----------|--------|--------|
| C-BOF-001      | Buffer Overflow           | 11    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-CMDI-001     | OS Command Injection      | 5     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-CMDI-001    | OS Command Injection      | 7     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-CODEI-001   | Code Injection            | 5     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-DESER-001   | Insecure Deserialization  | 5     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-SQLI-001    | SQL Injection             | 7     | 2      | 0            | 100.0%    | 77.8%  | 87.5%  |
| ALL-SECRET-001 | Hardcoded Credentials     | 6     | 1      | 0            | 100.0%    | 85.7%  | 92.3%  |
| C-FMT-001      | Format String             | 4     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-PATH-001    | Path Traversal            | 4     | 3      | 0            | 100.0%    | 57.1%  | 72.7%  |
| PY-XSS-001     | Cross-Site Scripting      | 10    | 2      | 0            | 100.0%    | 83.3%  | 90.9%  |
| ALL-CRYPTO-001 | Weak Cryptography         | 7     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-VALID-001   | Improper Input Validation | 5     | 0      | 1            | 83.3%     | 100.0% | 90.9%  |
| All            |                           | 76    | 8      | 1            | 98.7%     | 90.5%  | 94.4%  |

29 of the vulnerable places need data to be followed through another function, which Codibis does not do. Without them the recall is 98.2%.

### Python files: Codibis and Bandit

| Problem                    | Codibis found | Codibis false alarms | Bandit found | Bandit false alarms |
|----------------------------|------------------|-------------------------|--------------|---------------------|
| OS Command Injection       | 7 of 7           | 0                       | 7 of 7       | 2                   |
| Code Injection             | 5 of 5           | 0                       | 5 of 5       | 2                   |
| Insecure Deserialization   | 5 of 5           | 0                       | 4 of 5       | 1                   |
| SQL Injection              | 7 of 9           | 0                       | 8 of 9       | 5                   |
| Hardcoded Credentials      | 4 of 4           | 0                       | 3 of 4       | 1                   |
| Path Traversal             | 4 of 7           | 0                       | 0 of 7       | 0                   |
| Cross-Site Scripting       | 10 of 12         | 0                       | 0 of 12      | 0                   |
| Weak Cryptography          | 4 of 4           | 0                       | 3 of 4       | 1                   |
| Improper Input Validation  | 5 of 5           | 1                       | 0 of 5       | 0                   |
| All                        | 51 of 58         | 1                       | 30 of 58     | 12                  |
| Only what Bandit looks for | 42 of 46         | 0                       | 30 of 46     | 12                  |

Bandit: precision 71.4%, recall 51.7%. Codibis on the same files: precision 98.1%, recall 87.9%.

### C files: Codibis and Flawfinder

| Problem                        | Codibis found | Codibis false alarms | Flawfinder found | Flawfinder false alarms |
|--------------------------------|------------------|-------------------------|------------------|-------------------------|
| Buffer Overflow                | 11 of 11         | 0                       | 10 of 11         | 4                       |
| OS Command Injection           | 5 of 5           | 0                       | 5 of 5           | 5                       |
| Hardcoded Credentials          | 2 of 3           | 0                       | 0 of 3           | 0                       |
| Format String                  | 4 of 4           | 0                       | 4 of 4           | 0                       |
| Weak Cryptography              | 3 of 3           | 0                       | 0 of 3           | 0                       |
| All                            | 25 of 26         | 0                       | 19 of 26         | 9                       |
| Only what Flawfinder looks for | 23 of 23         | 0                       | 19 of 23         | 9                       |

Flawfinder: precision 67.9%, recall 73.1%. Codibis on the same files: precision 100.0%, recall 96.2%.

## Speed

| What                                         | Measured | Target       |
|----------------------------------------------|----------|--------------|
| Live scan of an 80-line file                 | 10.5 ms  | under 150 ms |
| Single C file                                | 3.1 ms   | under 300 ms |
| Project with 200 files                       | 0.55 s   | under 10 s   |
| One file with 5,000 lines and 1,000 findings | 0.54 s   | no target    |

## Real code: the Python standard library

557 files with 283,639 lines were scanned in 31.4 seconds (slowest file: 439 ms). This code is old and well reviewed, so a High report is most likely a false alarm. Codibis gave 3 of them:

* dis.py, line 802: PY-CODEI-001
* pydoc.py, line 1672: PY-VALID-001
* site.py, line 515: PY-PATH-001
