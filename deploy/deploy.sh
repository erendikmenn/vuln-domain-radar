#!/usr/bin/env bash
# Build the Lambda zip for arm64 / Python 3.12 and deploy the CloudFormation stack.
#
# Usage: AWS_PROFILE=<profile> deploy/deploy.sh [extra --parameter-overrides ...]
# Example: AWS_PROFILE=my-profile deploy/deploy.sh AlertEmail=me@example.com
set -euo pipefail

STACK=${STACK:-vuln-domain-radar}
REGION=${AWS_REGION:-$(aws configure get region)}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BUILD="$ROOT/build/lambda"
ZIP="$ROOT/build/vuln-domain-radar.zip"

ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
ARTIFACTS="vuln-domain-radar-artifacts-$ACCOUNT-$REGION"

echo "==> account $ACCOUNT, region $REGION"

echo "==> building $ZIP"
rm -rf "$BUILD" "$ZIP"
mkdir -p "$BUILD"
uv export --frozen --no-dev --no-hashes --no-emit-project -o "$ROOT/build/requirements.txt" >/dev/null
uv pip install --quiet \
  --target "$BUILD" \
  --python-version 3.12 \
  --python-platform aarch64-manylinux2014 \
  --only-binary :all: \
  -r "$ROOT/build/requirements.txt"
# The Lambda runtime already ships boto3/botocore; the copies only add size.
rm -rf "$BUILD"/boto3 "$BUILD"/botocore "$BUILD"/s3transfer "$BUILD"/boto3-* "$BUILD"/botocore-* "$BUILD"/s3transfer-*
cp -R "$ROOT/src/radar" "$BUILD/radar"
find "$BUILD" -name '__pycache__' -prune -exec rm -rf {} +
(cd "$BUILD" && zip -qr "$ZIP" .)
HASH=$(shasum -a 256 "$ZIP" | cut -c1-12)
KEY="lambda/vuln-domain-radar-$HASH.zip"
echo "    $(du -h "$ZIP" | cut -f1), key $KEY"

if ! aws s3api head-bucket --bucket "$ARTIFACTS" 2>/dev/null; then
  echo "==> creating artifact bucket $ARTIFACTS"
  if [ "$REGION" = "us-east-1" ]; then
    aws s3api create-bucket --bucket "$ARTIFACTS" >/dev/null
  else
    aws s3api create-bucket --bucket "$ARTIFACTS" \
      --create-bucket-configuration LocationConstraint="$REGION" >/dev/null
  fi
  aws s3api put-public-access-block --bucket "$ARTIFACTS" --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
fi

aws s3 cp --quiet "$ZIP" "s3://$ARTIFACTS/$KEY"

echo "==> deploying stack $STACK"
aws cloudformation deploy \
  --stack-name "$STACK" \
  --template-file "$ROOT/deploy/template.yaml" \
  --capabilities CAPABILITY_IAM \
  --parameter-overrides CodeBucket="$ARTIFACTS" CodeKey="$KEY" "$@"

aws cloudformation describe-stacks --stack-name "$STACK" \
  --query 'Stacks[0].Outputs' --output table
