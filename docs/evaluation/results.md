# Evaluation results

Made by `python tests/evaluate.py --write`.

## The honest comparison: first contact with unseen code

These are the first runs of version 1.0. Codibis was improved after each blind set, and the other tools were not. So this table uses the saved first run of Codibis. The tables further down show the current version.

| Test set    | Files  | Tool               | Found    | False alarms | Precision | Recall |
|-------------|--------|--------------------|----------|--------------|-----------|--------|
| blind set 1 | Python | Codibis, first run | 88 of 95 | 1            | 98.9%     | 92.6%  |
| blind set 1 | Python | Bandit             | 56 of 95 | 22           | 71.8%     | 58.9%  |
| blind set 1 | C      | Codibis, first run | 48 of 49 | 5            | 90.6%     | 98.0%  |
| blind set 1 | C      | Flawfinder         | 36 of 49 | 20           | 64.3%     | 73.5%  |
| blind set 2 | Python | Codibis, first run | 44 of 56 | 9            | 83.0%     | 78.6%  |
| blind set 2 | Python | Bandit             | 30 of 56 | 11           | 73.2%     | 53.6%  |
| blind set 2 | C      | Codibis, first run | 27 of 31 | 1            | 96.4%     | 87.1%  |
| blind set 2 | C      | Flawfinder         | 23 of 31 | 14           | 62.2%     | 74.2%  |
| blind set 3 | Python | Codibis, first run | 50 of 58 | 2            | 96.2%     | 86.2%  |
| blind set 3 | Python | Bandit             | 30 of 58 | 12           | 71.4%     | 51.7%  |
| blind set 3 | C      | Codibis, first run | 24 of 26 | 0            | 100.0%    | 92.3%  |
| blind set 3 | C      | Flawfinder         | 19 of 26 | 9            | 67.9%     | 73.1%  |

All first runs together: precision 94.0%, recall 89.2%.

## own samples

128 files, 155 vulnerable places.

| Rule           | Problem                     | Found | Missed | False alarms | Precision | Recall | F1     |
|----------------|-----------------------------|-------|--------|--------------|-----------|--------|--------|
| C-BOF-001      | Buffer Overflow             | 15    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-CMDI-001     | OS Command Injection        | 6     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| JS-CMDI-001    | OS Command Injection        | 5     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| JS-CODEI-001   | Code Injection              | 3     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| JS-SQLI-001    | SQL Injection               | 3     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-CMDI-001    | OS Command Injection        | 10    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-CODEI-001   | Code Injection              | 6     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-DESER-001   | Insecure Deserialization    | 6     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-SQLI-001    | SQL Injection               | 10    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| ALL-SECRET-001 | Hardcoded Credentials       | 15    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-DFREE-001    | Double Free                 | 4     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-FMT-001      | Format String               | 5     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-UAF-001      | Use After Free              | 4     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-VALID-001    | Improper Input Validation   | 4     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| JS-PATH-001    | Path Traversal              | 4     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| JS-SSRF-001    | Server-Side Request Forgery | 4     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| JS-XSS-001     | Cross-Site Scripting        | 6     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-PATH-001    | Path Traversal              | 8     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-SSRF-001    | Server-Side Request Forgery | 4     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-XSS-001     | Cross-Site Scripting        | 5     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-XXE-001     | XML External Entities       | 4     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| ALL-CRYPTO-001 | Weak Cryptography           | 12    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| JS-REDIR-001   | Open Redirect               | 4     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-REDIR-001   | Open Redirect               | 4     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-VALID-001   | Improper Input Validation   | 4     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| All            |                             | 155   | 0      | 0            | 100.0%    | 100.0% | 100.0% |

### Python files: Codibis and Bandit

| Problem                     | Codibis found | Codibis false alarms | Bandit found | Bandit false alarms |
|-----------------------------|---------------|----------------------|--------------|---------------------|
| OS Command Injection        | 10 of 10      | 0                    | 8 of 10      | 6                   |
| Code Injection              | 6 of 6        | 0                    | 5 of 6       | 2                   |
| Insecure Deserialization    | 6 of 6        | 0                    | 6 of 6       | 2                   |
| SQL Injection               | 10 of 10      | 0                    | 8 of 10      | 7                   |
| Hardcoded Credentials       | 6 of 6        | 0                    | 2 of 6       | 8                   |
| Path Traversal              | 8 of 8        | 0                    | 0 of 8       | 0                   |
| Server-Side Request Forgery | 4 of 4        | 0                    | 1 of 4       | 1                   |
| Cross-Site Scripting        | 5 of 5        | 0                    | 1 of 5       | 1                   |
| XML External Entities       | 4 of 4        | 0                    | 1 of 4       | 3                   |
| Weak Cryptography           | 5 of 5        | 0                    | 4 of 5       | 2                   |
| Open Redirect               | 4 of 4        | 0                    | 0 of 4       | 0                   |
| Improper Input Validation   | 4 of 4        | 0                    | 0 of 4       | 0                   |
| All                         | 72 of 72      | 0                    | 36 of 72     | 32                  |
| Only what Bandit looks for  | 56 of 56      | 0                    | 36 of 56     | 32                  |

Bandit: precision 52.9%, recall 50.0%. Codibis on the same files: precision 100.0%, recall 100.0%.

### C files: Codibis and Flawfinder

| Problem                        | Codibis found | Codibis false alarms | Flawfinder found | Flawfinder false alarms |
|--------------------------------|---------------|----------------------|------------------|-------------------------|
| Buffer Overflow                | 15 of 15      | 0                    | 14 of 15         | 21                      |
| OS Command Injection           | 6 of 6        | 0                    | 6 of 6           | 7                       |
| Hardcoded Credentials          | 5 of 5        | 0                    | 0 of 5           | 0                       |
| Double Free                    | 4 of 4        | 0                    | 0 of 4           | 0                       |
| Format String                  | 5 of 5        | 0                    | 5 of 5           | 6                       |
| Use After Free                 | 4 of 4        | 0                    | 0 of 4           | 0                       |
| Improper Input Validation      | 4 of 4        | 0                    | 0 of 4           | 0                       |
| Weak Cryptography              | 3 of 3        | 0                    | 0 of 3           | 0                       |
| All                            | 46 of 46      | 0                    | 25 of 46         | 34                      |
| Only what Flawfinder looks for | 29 of 29      | 0                    | 25 of 29         | 34                      |

Flawfinder: precision 42.4%, recall 54.3%. Codibis on the same files: precision 100.0%, recall 100.0%.

## blind set 1

50 files, 144 vulnerable places, 169 labelled safe look-alikes.

**First run, before anything was changed:** precision 95.8%, recall 94.4%, F1 95.1%.

Now:

| Rule           | Problem                   | Found | Missed | False alarms | Precision | Recall | F1     |
|----------------|---------------------------|-------|--------|--------------|-----------|--------|--------|
| C-BOF-001      | Buffer Overflow           | 20    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-CMDI-001     | OS Command Injection      | 9     | 0      | 1            | 90.0%     | 100.0% | 94.7%  |
| PY-CMDI-001    | OS Command Injection      | 10    | 1      | 0            | 100.0%    | 90.9%  | 95.2%  |
| PY-CODEI-001   | Code Injection            | 9     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-DESER-001   | Insecure Deserialization  | 10    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-SQLI-001    | SQL Injection             | 12    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| ALL-SECRET-001 | Hardcoded Credentials     | 11    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-FMT-001      | Format String             | 8     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-PATH-001    | Path Traversal            | 15    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-XSS-001     | Cross-Site Scripting      | 12    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| ALL-CRYPTO-001 | Weak Cryptography         | 17    | 1      | 0            | 100.0%    | 94.4%  | 97.1%  |
| PY-VALID-001   | Improper Input Validation | 9     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| All            |                           | 142   | 2      | 1            | 99.3%     | 98.6%  | 99.0%  |

### Python files: Codibis and Bandit

| Problem                    | Codibis found | Codibis false alarms | Bandit found | Bandit false alarms |
|----------------------------|---------------|----------------------|--------------|---------------------|
| OS Command Injection       | 10 of 11      | 0                    | 11 of 11     | 3                   |
| Code Injection             | 9 of 9        | 0                    | 9 of 9       | 2                   |
| Insecure Deserialization   | 10 of 10      | 0                    | 10 of 10     | 2                   |
| SQL Injection              | 12 of 12      | 0                    | 9 of 12      | 8                   |
| Hardcoded Credentials      | 6 of 6        | 0                    | 6 of 6       | 2                   |
| Path Traversal             | 15 of 15      | 0                    | 0 of 15      | 0                   |
| Cross-Site Scripting       | 12 of 12      | 0                    | 2 of 12      | 3                   |
| Weak Cryptography          | 10 of 11      | 0                    | 9 of 11      | 2                   |
| Improper Input Validation  | 9 of 9        | 0                    | 0 of 9       | 0                   |
| All                        | 93 of 95      | 0                    | 56 of 95     | 22                  |
| Only what Bandit looks for | 69 of 71      | 0                    | 56 of 71     | 22                  |

Bandit: precision 71.8%, recall 58.9%. Codibis on the same files: precision 100.0%, recall 97.9%.

### C files: Codibis and Flawfinder

| Problem                        | Codibis found | Codibis false alarms | Flawfinder found | Flawfinder false alarms |
|--------------------------------|---------------|----------------------|------------------|-------------------------|
| Buffer Overflow                | 20 of 20      | 0                    | 19 of 20         | 15                      |
| OS Command Injection           | 9 of 9        | 1                    | 9 of 9           | 2                       |
| Hardcoded Credentials          | 5 of 5        | 0                    | 0 of 5           | 0                       |
| Format String                  | 8 of 8        | 0                    | 8 of 8           | 3                       |
| Weak Cryptography              | 7 of 7        | 0                    | 0 of 7           | 0                       |
| All                            | 49 of 49      | 1                    | 36 of 49         | 20                      |
| Only what Flawfinder looks for | 44 of 44      | 1                    | 36 of 44         | 20                      |

Flawfinder: precision 64.3%, recall 73.5%. Codibis on the same files: precision 98.0%, recall 100.0%.

## blind set 2

34 files, 87 vulnerable places, 105 labelled safe look-alikes.

**First run, before anything was changed:** precision 87.7%, recall 81.6%, F1 84.5%.

Now:

| Rule           | Problem                   | Found | Missed | False alarms | Precision | Recall | F1     |
|----------------|---------------------------|-------|--------|--------------|-----------|--------|--------|
| C-BOF-001      | Buffer Overflow           | 13    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-CMDI-001     | OS Command Injection      | 5     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-CMDI-001    | OS Command Injection      | 7     | 1      | 2            | 77.8%     | 87.5%  | 82.4%  |
| PY-CODEI-001   | Code Injection            | 4     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-DESER-001   | Insecure Deserialization  | 4     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-SQLI-001    | SQL Injection             | 8     | 1      | 0            | 100.0%    | 88.9%  | 94.1%  |
| ALL-SECRET-001 | Hardcoded Credentials     | 7     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-FMT-001      | Format String             | 6     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-PATH-001    | Path Traversal            | 8     | 1      | 0            | 100.0%    | 88.9%  | 94.1%  |
| PY-XSS-001     | Cross-Site Scripting      | 9     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| ALL-CRYPTO-001 | Weak Cryptography         | 8     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-VALID-001   | Improper Input Validation | 4     | 1      | 0            | 100.0%    | 80.0%  | 88.9%  |
| All            |                           | 83    | 4      | 2            | 97.6%     | 95.4%  | 96.5%  |

### Python files: Codibis and Bandit

| Problem                    | Codibis found | Codibis false alarms | Bandit found | Bandit false alarms |
|----------------------------|---------------|----------------------|--------------|---------------------|
| OS Command Injection       | 7 of 8        | 2                    | 5 of 8       | 3                   |
| Code Injection             | 4 of 4        | 0                    | 4 of 4       | 2                   |
| Insecure Deserialization   | 4 of 4        | 0                    | 4 of 4       | 1                   |
| SQL Injection              | 8 of 9        | 0                    | 8 of 9       | 4                   |
| Hardcoded Credentials      | 4 of 4        | 0                    | 3 of 4       | 1                   |
| Path Traversal             | 8 of 9        | 0                    | 0 of 9       | 0                   |
| Cross-Site Scripting       | 9 of 9        | 0                    | 2 of 9       | 0                   |
| Weak Cryptography          | 4 of 4        | 0                    | 4 of 4       | 0                   |
| Improper Input Validation  | 4 of 5        | 0                    | 0 of 5       | 0                   |
| All                        | 52 of 56      | 2                    | 30 of 56     | 11                  |
| Only what Bandit looks for | 40 of 42      | 2                    | 30 of 42     | 11                  |

Bandit: precision 73.2%, recall 53.6%. Codibis on the same files: precision 96.3%, recall 92.9%.

### C files: Codibis and Flawfinder

| Problem                        | Codibis found | Codibis false alarms | Flawfinder found | Flawfinder false alarms |
|--------------------------------|---------------|----------------------|------------------|-------------------------|
| Buffer Overflow                | 13 of 13      | 0                    | 11 of 13         | 11                      |
| OS Command Injection           | 5 of 5        | 0                    | 5 of 5           | 3                       |
| Hardcoded Credentials          | 3 of 3        | 0                    | 0 of 3           | 0                       |
| Format String                  | 6 of 6        | 0                    | 6 of 6           | 0                       |
| Weak Cryptography              | 4 of 4        | 0                    | 1 of 4           | 0                       |
| All                            | 31 of 31      | 0                    | 23 of 31         | 14                      |
| Only what Flawfinder looks for | 28 of 28      | 0                    | 23 of 28         | 14                      |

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
| PY-SQLI-001    | SQL Injection             | 9     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| ALL-SECRET-001 | Hardcoded Credentials     | 6     | 1      | 0            | 100.0%    | 85.7%  | 92.3%  |
| C-FMT-001      | Format String             | 4     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-PATH-001    | Path Traversal            | 7     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-XSS-001     | Cross-Site Scripting      | 12    | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| ALL-CRYPTO-001 | Weak Cryptography         | 7     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-VALID-001   | Improper Input Validation | 5     | 0      | 1            | 83.3%     | 100.0% | 90.9%  |
| All            |                           | 83    | 1      | 1            | 98.8%     | 98.8%  | 98.8%  |

29 of the vulnerable places need data to be followed through another function. Codibis found 29 of them. Without them the recall is 98.2%.

### Python files: Codibis and Bandit

| Problem                    | Codibis found | Codibis false alarms | Bandit found | Bandit false alarms |
|----------------------------|---------------|----------------------|--------------|---------------------|
| OS Command Injection       | 7 of 7        | 0                    | 7 of 7       | 2                   |
| Code Injection             | 5 of 5        | 0                    | 5 of 5       | 2                   |
| Insecure Deserialization   | 5 of 5        | 0                    | 4 of 5       | 1                   |
| SQL Injection              | 9 of 9        | 0                    | 8 of 9       | 5                   |
| Hardcoded Credentials      | 4 of 4        | 0                    | 3 of 4       | 1                   |
| Path Traversal             | 7 of 7        | 0                    | 0 of 7       | 0                   |
| Cross-Site Scripting       | 12 of 12      | 0                    | 0 of 12      | 0                   |
| Weak Cryptography          | 4 of 4        | 0                    | 3 of 4       | 1                   |
| Improper Input Validation  | 5 of 5        | 1                    | 0 of 5       | 0                   |
| All                        | 58 of 58      | 1                    | 30 of 58     | 12                  |
| Only what Bandit looks for | 46 of 46      | 0                    | 30 of 46     | 12                  |

Bandit: precision 71.4%, recall 51.7%. Codibis on the same files: precision 98.3%, recall 100.0%.

### C files: Codibis and Flawfinder

| Problem                        | Codibis found | Codibis false alarms | Flawfinder found | Flawfinder false alarms |
|--------------------------------|---------------|----------------------|------------------|-------------------------|
| Buffer Overflow                | 11 of 11      | 0                    | 10 of 11         | 4                       |
| OS Command Injection           | 5 of 5        | 0                    | 5 of 5           | 5                       |
| Hardcoded Credentials          | 2 of 3        | 0                    | 0 of 3           | 0                       |
| Format String                  | 4 of 4        | 0                    | 4 of 4           | 0                       |
| Weak Cryptography              | 3 of 3        | 0                    | 0 of 3           | 0                       |
| All                            | 25 of 26      | 0                    | 19 of 26         | 9                       |
| Only what Flawfinder looks for | 23 of 23      | 0                    | 19 of 23         | 9                       |

Flawfinder: precision 67.9%, recall 73.1%. Codibis on the same files: precision 100.0%, recall 96.2%.

## held-out set for version 1.1

22 files, 43 vulnerable places, 54 labelled safe look-alikes.

**First run, before anything was changed:** precision 93.2%, recall 95.3%, F1 94.3%.

Now:

| Rule         | Problem                     | Found | Missed | False alarms | Precision | Recall | F1     |
|--------------|-----------------------------|-------|--------|--------------|-----------|--------|--------|
| C-BOF-001    | Buffer Overflow             | 1     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-CMDI-001   | OS Command Injection        | 1     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-CMDI-001  | OS Command Injection        | 3     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-CODEI-001 | Code Injection              | 1     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-DESER-001 | Insecure Deserialization    | 1     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-SQLI-001  | SQL Injection               | 3     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-DFREE-001  | Double Free                 | 3     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-FMT-001    | Format String               | 1     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-UAF-001    | Use After Free              | 6     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| C-VALID-001  | Improper Input Validation   | 5     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-PATH-001  | Path Traversal              | 2     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-SSRF-001  | Server-Side Request Forgery | 5     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-XSS-001   | Cross-Site Scripting        | 1     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-XXE-001   | XML External Entities       | 3     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-REDIR-001 | Open Redirect               | 4     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| PY-VALID-001 | Improper Input Validation   | 3     | 0      | 0            | 100.0%    | 100.0% | 100.0% |
| All          |                             | 43    | 0      | 0            | 100.0%    | 100.0% | 100.0% |

21 of the vulnerable places need data to be followed through another function. Codibis found 21 of them. Without them the recall is 100.0%.

### Python files: Codibis and Bandit

| Problem                     | Codibis found | Codibis false alarms | Bandit found | Bandit false alarms |
|-----------------------------|---------------|----------------------|--------------|---------------------|
| OS Command Injection        | 3 of 3        | 0                    | 2 of 3       | 1                   |
| Code Injection              | 1 of 1        | 0                    | 1 of 1       | 0                   |
| Insecure Deserialization    | 1 of 1        | 0                    | 1 of 1       | 0                   |
| SQL Injection               | 3 of 3        | 0                    | 3 of 3       | 3                   |
| Path Traversal              | 2 of 2        | 0                    | 0 of 2       | 0                   |
| Server-Side Request Forgery | 5 of 5        | 0                    | 1 of 5       | 1                   |
| Cross-Site Scripting        | 1 of 1        | 0                    | 0 of 1       | 0                   |
| XML External Entities       | 3 of 3        | 0                    | 1 of 3       | 2                   |
| Open Redirect               | 4 of 4        | 0                    | 0 of 4       | 0                   |
| Improper Input Validation   | 3 of 3        | 0                    | 0 of 3       | 0                   |
| All                         | 26 of 26      | 0                    | 9 of 26      | 7                   |
| Only what Bandit looks for  | 17 of 17      | 0                    | 9 of 17      | 7                   |

Bandit: precision 56.2%, recall 34.6%. Codibis on the same files: precision 100.0%, recall 100.0%.

### C files: Codibis and Flawfinder

| Problem                        | Codibis found | Codibis false alarms | Flawfinder found | Flawfinder false alarms |
|--------------------------------|---------------|----------------------|------------------|-------------------------|
| Buffer Overflow                | 1 of 1        | 0                    | 1 of 1           | 3                       |
| OS Command Injection           | 1 of 1        | 0                    | 1 of 1           | 1                       |
| Double Free                    | 3 of 3        | 0                    | 0 of 3           | 0                       |
| Format String                  | 1 of 1        | 0                    | 1 of 1           | 1                       |
| Use After Free                 | 6 of 6        | 0                    | 0 of 6           | 0                       |
| Improper Input Validation      | 5 of 5        | 0                    | 0 of 5           | 0                       |
| All                            | 17 of 17      | 0                    | 3 of 17          | 5                       |
| Only what Flawfinder looks for | 3 of 3        | 0                    | 3 of 3           | 5                       |

Flawfinder: precision 37.5%, recall 17.6%. Codibis on the same files: precision 100.0%, recall 100.0%.

## Speed

| What                                         | Measured | Target       |
|----------------------------------------------|----------|--------------|
| Live scan of an 80-line file                 | 13.0 ms  | under 150 ms |
| Single C file                                | 6.2 ms   | under 300 ms |
| Project with 200 files                       | 0.64 s   | under 10 s   |
| One file with 5,000 lines and 1,000 findings | 0.69 s   | no target    |

## Real code: the Python standard library

540 files with 278,201 lines were scanned in 15.2 seconds (slowest file: 2504 ms). This code is old and well reviewed, so a High report is most likely a false alarm. Codibis gave 9 of them:

* _pyrepl/pager.py, line 142: PY-CMDI-001
* _pyrepl/pager.py, line 175: PY-CMDI-001
* pydoc_data/module_docs.py, line 183: ALL-SECRET-001
* pydoc_data/module_docs.py, line 256: ALL-SECRET-001
* runpy.py, line 88: PY-CODEI-001
* shlex.py, line 286: PY-PATH-001
* site.py, line 242: PY-PATH-001
* site.py, line 617: PY-PATH-001
* sqlite3/__main__.py, line 25: PY-SQLI-001
