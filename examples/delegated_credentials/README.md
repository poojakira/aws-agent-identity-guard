# Delegated credentials in a mocked AWS session

**Use a temporary workload session and check the correct trust policy for the operation.** The mock demonstrates expiry and local request handling. It cannot validate an identity provider, a real AWS trust relationship or effective access.

| Operation | What to inspect | Local evidence |
| --- | --- | --- |
| [AssumeRoleWithWebIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html) | Federated provider and token audience and subject | The helper builds the policy. Moto returns temporary credentials for a synthetic token. |
| [AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html) | For a third-party deputy, bind its AWS principal to the expected external ID | A separate policy fixture checks the condition. This operation is not invoked. |

The web identity API has no `ExternalId` request parameter. The demo's `expected_external_id` and `provided_external_id` model a local tenant check before the mock exchange. The tests reject missing and mismatched values locally. This cannot prove AWS would reject a request. An [external ID](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_common-scenarios_third-party.html) identifies a delegation context and is not a secret.

## How to verify (reproduce it yourself)

This demo needs `moto` and `boto3`. A local `.venv-demo` is fine:

```powershell
# Windows PowerShell, from the repo root
py -3.12 -m venv .venv-demo
.\.venv-demo\Scripts\python.exe -m pip install --upgrade pip
.\.venv-demo\Scripts\python.exe -m pip install "moto[sts]" boto3 pytest

# Run the tests (all MOCKED — no real AWS)
.\.venv-demo\Scripts\python.exe -m pytest examples/delegated_credentials/test_delegated_credentials.py -v

# Optional: run the narrated MOCKED demo
.\.venv-demo\Scripts\python.exe examples/delegated_credentials/delegated_credentials.py
```

```bash
# macOS / Linux
python3.12 -m venv .venv-demo
./.venv-demo/bin/python -m pip install "moto[sts]" boto3 pytest
./.venv-demo/bin/python -m pytest examples/delegated_credentials/test_delegated_credentials.py -v
```
