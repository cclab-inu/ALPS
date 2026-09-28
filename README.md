# ALPS

![alps overviews](./docs/img/alps-overviews.png)

ALPS is an automated least-privilege enforcement framework for serverless functions. It extracts the permissions a function actually needs directly from its source code, generates the corresponding vendor-native policy, and keeps verifying every SDK call inside the function at runtime, without requiring deep knowledge of IAM or cloud provider permission models.

> This project was presented at **IEEE INFOCOM 2026** as 
**"ALPS: Automated Least-Privilege Enforcement for Securing Serverless Functions".**


## ✨ Key Features
- **Code-Driven Extraction**: Derives precise permission requirements from function code using serverless-tailored static analysis. (Coverage 94.8% over 8,322 real-world functions)

- **Vendor- and Language-Agnostic Support**: Supports three cloud providers (AWS, Google Cloud, Azure) and three languages (JavaScript, Python, Go), automatically detecting the target from the sources.

- **Deployment-Aware Resolution**: Recovers resource names from `serverless.yml`, SAM/CloudFormation, Terraform, gcloud YAML, `local.settings.json` and ARM templates, keeping the unresolved template beside the resolved value.

- **In-Function Runtime Verification**: Installs on the SDK's own interception point to block unauthorized calls, so widening the deployed policy does not widen what the function may do.

- **LLM-Assisted Code Integration**: Generates the verification code for SDK shapes the deterministic rules do not cover, validating every generation before it is accepted. (BLEU ↑ 220%, ChrF++ ↑ 124%, ROUGE-2 ↑ 100%)

- **Extensible Permission Catalog**: Ships the AWS catalog in full (379 services, 14,548 actions) and generates the CodeQL libraries and the compact runtime catalog from it, so adding a service means editing JSON rather than query code.

## 🚀 Getting Started

### Prerequisites
- CodeQL CLI **bundle** version 2.27.0+
    - ✅ `export CODEQL=$HOME/tools/codeql/codeql`
- python version v3.10+.
- node version v18+ (for the JavaScript verifier).
- go version v1.21+ (for the Go verifier); v1.25+ to analyse the Go fixtures, whose modules declare it.

The bundle is required rather than the bare CLI, since it ships the standard libraries the ALPS queries build on.
```
$ mkdir -p ~/tools && cd ~/tools
$ curl -sL -o codeql-bundle.tar.gz \
    https://github.com/github/codeql-action/releases/latest/download/codeql-bundle-linux64.tar.gz
$ tar xzf codeql-bundle.tar.gz
$ $HOME/tools/codeql/codeql version
```

### ⚙️ Python Setup
To run the extraction pipeline and the optional LLM integration backend, set up a Python virtual environment and install the required dependencies.

#### 1. Create a Virtual Environment
```
$ sudo apt install -y python3-pip python3-venv
$ python3 -m venv alps
$ source alps/bin/activate
```

#### 2. Install Required Libraries
```
$ pip install pyyaml
```
`pyyaml` is the only hard dependency. The LLM integration backend additionally needs:
```
$ pip install torch transformers peft accelerate
```

#### 3. Hugging Face Login (Required for the `llm` backend)
The ALPS adapter is gated, so accept the conditions on [its model page](https://huggingface.co/cclabinu/alps-deepseek-lora-v5) and then log in:
```
$ huggingface-cli login
```

### 🧪 Sample Function Setup
The repository ships fourteen sample functions under `fixtures/`, each with its own deployment manifest. The twelve below also carry hand-derived ground truth:
- AWS: `aws_js`, `aws_py`, `aws_go`
- Google Cloud: `google_js`, `google_py`, `google_go`
- Azure: `azure_js`, `azure_py`, `azure_go`
- Hard cases: `hard_js`, `hard_py`, `hard_go` (reflective dispatch, interprocedural resource names)

Two further fixtures cover enforcement behaviour rather than extraction accuracy: `drift_py` (a function whose deployed policy is later widened) and `undeclared_js` (a call to a resource no manifest declares).

You can also point ALPS at your own function package. For Example,
```
$ git clone https://github.com/serverless/examples.git
$ python3 alps.py extract \
    --source examples/aws-node-http-api-dynamodb --out ./out
```

### 🔄 Running ALPS
ALPS runs in two phases:
- Extraction Phase: Analyzes the function source and emits the least-privilege policy and the runtime allowlist.
- Integration Phase: Instruments the function package so the verifier checks every SDK call.

You can select the instrumentation strategy using the `--backend` option, and the target using `--vendor` and `--language`.

#### 📌 Default Behavior
When you simply run:
```
$ python3 alps.py extract --source fixtures/aws_js --out ./out
```

The following default settings are applied:
- `--vendor`, `--language`: detected from the sources
- `--account-id`, `--region`: `*` (wildcard)
- `--codeql-bin`: `$CODEQL`, then `codeql` on `PATH`

The integration phase defaults to the rule-driven backend, which internally maps to:
```
integrate/instrument.py --backend deterministic
```
The fine-tuned adapter and the dataset it was trained on are released separately:
```
model:   https://huggingface.co/cclabinu/alps-deepseek-lora-v5
dataset: https://huggingface.co/datasets/cclabinu/alps
```
> ⚠️ **Note**: The adapter is gated — accept the conditions on its model page and `huggingface-cli login` before the `llm` backend can load it. The dataset is public and needs no access request. The `deterministic` backend needs no model at all and is what the default path uses.

#### 🧩 Extraction Phase (Least-Privilege Generation)
In the extraction phase, ALPS builds a CodeQL database, runs the language's query, resolves the deployment environment, and emits the policy.

```
$ python3 alps.py extract \
    --source fixtures/aws_js --out ./out \
    --account-id 123456789012 --region ap-northeast-2 \
    --codeql-bin $CODEQL
```
You can now see the extracted result:
```
[ALPS] aws_js: vendor=aws language=javascript rows=14 requirements=11 permissions=10 env-resolved=9/9 total=12.59s
```
The run writes `policy.json` (the policy to deploy), `allowlist.json` (what the verifier loads), `environment.json`, `summary.json` and the raw `alps.csv`.

#### 🧩 Integration Phase (Runtime Verification)
In the integration phase, ALPS injects the verifier into the function package without rewriting any call site:

```
$ python3 integrate/instrument.py \
    --source fixtures/aws_js --allowlist ./out/allowlist.json \
    --out ./instrumented --language javascript --vendor aws
```
The verifier is injected as a prologue and the allowlist is bundled alongside it, so no call site is rewritten:
```
$ head -8 ./instrumented/src/handler.js
'use strict';
/* --- ALPS runtime verification (generated) --------------------------- */
const __alps = require('../alps/alps-runtime.js');
const __alpsCatalog = require('../alps/alps-catalog.js');
const __alpsVerifier = new __alps.Verifier({
  allowlist: require('../alps/allowlist.json'),
  mode: process.env.ALPS_MODE || 'enforce',
});
```
Deploy `./instrumented` as the function package. Enforcement is controlled at runtime:
```
$ export ALPS_MODE=enforce          # enforce | monitor | off
$ export ALPS_REFRESH_MS=100        # environment re-read interval
```

To generate the verification code with the fine-tuned model instead of the rules, pass the adapter:
```
$ huggingface-cli download cclabinu/alps-deepseek-lora-v5 \
    --include "checkpoint-9702/*" --local-dir ./alps-lora
$ python3 integrate/instrument.py \
    --source fixtures/aws_js --allowlist ./out/allowlist.json \
    --out ./instrumented --language javascript --vendor aws \
    --backend llm --adapter ./alps-lora/checkpoint-9702
```
Every generation is validated before it is accepted: it must parse, must keep the handler exports the original had, and must contain a verifier call. Anything that fails falls back to the deterministic output, so a wrong rewrite never ships. Pass `--no-fallback` to fail instead.

## 🔧 Extending the Permission Catalog
ALPS keeps its permission knowledge in `catalog/` as plain JSON, and generates everything that consumes it. To support a new service, edit the catalog and regenerate, never the query code.
```
# catalog/aws.json (excerpt)
"dynamodb": {
  "iam_prefix": "dynamodb",
  "scoped": true,
  "resource": {
    "kind": "table",
    "params": ["TableName"],
    "arn": "arn:aws:dynamodb:{region}:{account}:table/{TableName}"
  },
  "actions": {
    "PutItem": {
      "javascript": ["PutCommand", "PutItemCommand", "put", "putItem"],
      "python": ["put_item"],
      "go": ["PutItem"]
    }
  }
}
```

Example usage:
```
$ python3 codegen/build_catalog.py         # -> catalog/aws.json
$ python3 codegen/gen_ql.py                # -> queries/<lang>/AlpsCatalog.qll
$ python3 codegen/gen_runtime_catalog.py   # -> runtime/catalog.runtime.json
```

The generated `queries/<lang>/AlpsCatalog.qll` carries the full AWS table (379 services, 14,548 actions), while `runtime/catalog.runtime.json` holds only the IAM prefixes, resource parameters and templates the verifier needs, so the 3.5 MB build-time catalog never ships inside the function.


## License

Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
