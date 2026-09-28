# End-to-end instrumentation tests

These run an ALPS-instrumented function package against the **real** SDKs and
check that the verifier stops an abusive call before the request is signed and
sent. They need the instrumented packages and the SDKs on disk:

```bash
SP=/tmp/alps-e2e && mkdir -p $SP && cd $SP && npm install aws-sdk   # for the JS test
pip install boto3                                                    # for the Python test

python3 alps_plus/alps.py extract --source alps_plus/fixtures/aws_js --out $SP/out_aws_js \
        --account-id 123456789012 --region ap-northeast-2
python3 alps_plus/integrate/instrument.py --source alps_plus/fixtures/aws_js \
        --allowlist $SP/out_aws_js/allowlist.json --out $SP/inst_aws_js \
        --language javascript --vendor aws --account-id 123456789012 --region ap-northeast-2
ln -sfn $SP/node_modules $SP/inst_aws_js/node_modules

cp alps_plus/tests/e2e_instrumented_js.js $SP/e2e_js.js && (cd $SP && node e2e_js.js)
```

The Python test follows the same shape with `--language python`.

Both tests exercise the post-deployment configuration behaviour by changing an environment
variable mid-run. The verifier re-reads configuration at most every
`ALPS_REFRESH_MS` (default 100 ms), so the tests wait past that window before
asserting; set `ALPS_REFRESH_MS=0` to make every check re-read.

## Go

The Go path needs the module cache populated, then builds the generated guard
package against the real `aws-sdk-go-v2`:

```bash
python3 alps_plus/alps.py extract --source alps_plus/fixtures/aws_go/src --out $SP/out_aws_go \
        --vendor aws --language go --account-id 123456789012 --region ap-northeast-2
python3 alps_plus/integrate/instrument.py --source alps_plus/fixtures/aws_go/src \
        --allowlist $SP/out_aws_go/allowlist.json --out $SP/inst_aws_go \
        --language go --vendor aws --account-id 123456789012 --region ap-northeast-2

cp -r alps_plus/runtime/go/alpsruntime $SP/inst_aws_go/alps/
cp alps_plus/tests/e2e_instrumented_go_test.go $SP/inst_aws_go/
cd $SP/inst_aws_go && go mod tidy && go test -run TestGuard -v .
```

`TestGuardAllowsLegitimateCall` is expected to reach the network and fail there
on credentials; what it asserts is that the failure is *not* an ALPS denial.
