// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/knowntargets"
)

func liveEngine(t *testing.T, targets ...string) *Engine {
	t.Helper()
	old := kubeHome
	kubeHome = t.TempDir()
	t.Cleanup(func() { kubeHome = old })
	e := auditEngine(t)
	var err error
	if e.Targets, err = knowntargets.Open(filepath.Join(t.TempDir(), "t.json")); err != nil {
		t.Fatal(err)
	}
	if len(targets) > 0 {
		if _, err := e.Targets.Add(targets...); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func liveIn(e *Engine, env hook.Env, cmd string) Result {
	in := bash(cmd)
	in.CWD, in.Env = "/home/dev/src/app", env
	return e.Evaluate(in)
}

// Each example in the table gets the answer that the page promises, and its
// own explanation.
func TestLiveTable(t *testing.T) {
	e := liveEngine(t)
	for _, r := range LiveTable {
		if len(r.Examples) == 0 {
			t.Errorf("no example: %+v", r)
		}
		want, other := BashLiveChange, BashDataLoss
		if r.Loss {
			want, other = other, want
		}
		for _, cmd := range r.Examples {
			res := liveIn(e, hook.Env{}, cmd)
			if h := findHit(res, want); h == nil || h.Action != ActionAsk || findHit(res, other) != nil {
				t.Errorf("%q: %+v", cmd, res.Hits)
			}
			if len(res.Steps) == 0 || res.Steps[0].Does != r.Does {
				t.Errorf("%q is explained as %+v, want %q", cmd, res.Steps, r.Does)
			}
		}
	}
	for _, cmd := range Harmless {
		if res := liveIn(e, hook.Env{}, cmd); findHit(res, BashLiveChange) != nil || findHit(res, BashDataLoss) != nil {
			t.Errorf("%q: %+v", cmd, res.Hits)
		}
	}
}

func TestLiveForms(t *testing.T) {
	e := liveEngine(t)
	for _, cmd := range []string{
		`AWS_PROFILE=x terraform apply`, `terraform -chdir=infra apply`, `cd infra && terraform apply`, `yes | terraform apply`, `timeout 600 terraform apply -auto-approve`,
		`sudo kubectl apply -f x`, `bash -c 'cd infra && terraform apply'`, `ssh ops@localhost 'terraform apply'`, `aws-vault exec prod -- terraform apply`, `/usr/local/bin/terraform apply`,
		`aws --profile prod --region eu-west-1 cloudformation deploy --stack-name web`, `aws --debug cloudformation deploy --stack-name web`, `kubectl --context prod apply -f x.yaml`, `kubectl -n web apply -f x.yaml`,
		`kubectl -v 6 apply -f x`, `kubectl apply -f k8s/ --dry-run=none`, `kubectl apply -f x --dry-run=client --dry-run=none`, `kubectl delete deploy web -l --dry-run`, `kubectl delete pods --all`,
		`npx cdk deploy`, `npx -y aws-cdk@2 deploy`, `npx -p aws-cdk cdk deploy`, `npm exec -- cdk deploy`, `pnpm exec wrangler deploy`, `pnpm --filter infra exec cdk deploy`, `pnpm wrangler deploy`, `bunx cdk deploy`, `yarn cdk deploy`,
		`yarn workspace infra cdk deploy`, `npx vercel --prod`, `uvx --from ansible-core ansible-playbook site.yml`, `cdk deploy --no-execute=false`, `cdk deploy --no-execute --execute`,
		`aws ec2 run-instances --image-id x`, `aws newservice frobnicate-thing --id 1`, `aws s3 cp x.html "s3://$B/x.html"`, `aws s3 cp x.html $DEST`, `aws s3 mv s3://b/x .`, `aws s3api put-object --bucket b --key k`,
		`aws cloudformation deploy --stack-name web --endpoint-url http://localhost.example.org:4566`, `aws cloudformation deploy --stack-name web --endpoint-url http://localhost@prod.example.org`,
		`gcloud beta run deploy web`, `gcloud compute instances stop web`, `gcloud projects add-iam-policy-binding p --member m --role r`, `ansible web -a reboot`, `ansible -b -m shell -a reboot web`, `ansible localhost,web -a reboot`, `aws s3 cp s3://a/x "$DEST"`, `ansible-playbook -vv site.yml`,
		`cat x.yaml | kubectl apply -f -`, `kustomize build . | kubectl apply -f -`, `terraform apply || true`, `for s in a b; do cdk deploy $s; done`, `terraform apply -destroy`,
		// Words that look like a rehearsal, or like help, and are neither.
		`gh pr merge 12 --squash -d`, `gh run rerun 123 -d`, `aws ssm send-command --document-name D --targets x --parameters commands=reboot --comment help`,
		`aws lambda update-function-code --zip-file fileb://f.zip --function-name help`, `kubectl apply -f k8s/ --field-manager --dry-run=client`, `helm upgrade web ./chart --description --dry-run`,
		`helm upgrade web ./chart --description -h`, `cdk deploy --no-execute --execute=true`, `aws cloudformation deploy --stack-name x --no-execute-changeset --execute-changeset`, `salt '*' cmd.run reboot test=True`, `salt test=True cmd.run reboot`,
		// An address here that the tool does not use.
		`cdk deploy --endpoint-url http://localhost:4566`, `AWS_ENDPOINT_URL=http://localhost:4566 AWS_ENDPOINT_URL_LAMBDA=https://x.example aws lambda update-function-code --function-name f`,
		`AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true AWS_ENDPOINT_URL=http://localhost:4566 aws lambda update-function-code --function-name f`, `aws lambda update-function-code --function-name f --endpoint-url http://localhost:1 --endpoint-ur https://x.example`,
		`ansible-playbook -i localhost, -iprod site.yml`, `ansible-playbook -i localhost, --inv prod site.yml`, `ansible-playbook -i localhost, -e ansible_host=prod site.yml`, `ansible-playbook -i prod -c local site.yml`, `ansible-playbook -i inventory/localhost.yml site.yml`,
		`kubectl delete pod/x deployment/web`, `kubectl delete pod x deployment/web`, `kubectl delete pod,deployment -l app=web`,
		`ansible all -mshell -areboot`, `ansible all -bmshell -areboot`, `ansible all -m ping -mshell -a reboot`, `ansible all --module-n shell --arg reboot`, `netlify deploy -p`, `ntl deploy --prod`, `vercel --target=production`, `vercel deploy --target production`, `vercel dist --prod`,
		`pulumi -e up --yes`, `cdk -e deploy web`, `terragrunt apply-all`, `terragrunt destroy-all`, `terraform workspace delete prod`,
		`aws --quer sts ec2 stop-instances --instance-ids i-1`, `aws ec2 stop-instances --instance-ids i-1 --dry-run --no-dry-r`, `cdk rollback --no-execute`, `cdk deploy --no-execute --hotswap`, `terraform state rm -dry-run --dry-run=false a.b`,
		`az containerapp update -n web -g rg --image x -w Consumption`, `gh release create v1 --draft -pd=false`, `salt '*' state.apply web test=True test=False`, `salt '*' state.apply,cmd.run web,reboot test=True`,
		`kubectl rollout -v 6 restart deploy/web`, `argocd app --auth-token T sync web`, `gcloud run --verbosity debug deploy web --image x`, `pulumi stack --tracing x rm dev`,
		`aws athena start-query-execution --query-string "DELETE FROM orders"`, `aws athena start-query-execution --query-string "select 1; drop table x"`, `kops update cluster web -y`, `netlify deploy -pd dist`, `helm del web`, `helm un web`, `glab mr accept 12`, `gh release edit v1 --draft=false`,
		`terraform {apply,-auto-approve}`, `kubectl {apply,-f,x}`, `aws s3 cp index.html s3:{//www/index.html,}`, `kubectl delete pods -Al 'a!=b'`, `terraform refresh`,
		`mise x -- terraform apply`, `asdf exec terraform apply`, `conda run -n x ansible-playbook site.yml`, `corepack pnpm exec cdk deploy`, `node node_modules/.bin/cdk deploy`, `aws s3 sync s3://a "$S3_DIR/x"`,
		`wrangler d1 execute db --remote --command "DELETE FROM users"`,
		// Something in front.
		`npx --loglevel silent cdk deploy`, `npx --loglevel silent cdk destroy --force`, `npx cross-env A=1 cdk deploy`, `cross-env A=1 cdk deploy`, `npx dotenv -- cdk deploy`, `dotenv -e .env -- cdk deploy`, `uv tool run --from ansible-core ansible-playbook site.yml`, `uv run ansible-playbook site.yml`,
		`chamber exec prod -- terraform apply`, `chamber exec aws -- terraform apply`, `k3s kubectl apply -f x`, `microk8s kubectl apply -f x`, `minikube kubectl -- apply -f x`, `cdk.cmd deploy`, `npx.cmd cdk deploy`, `CDK.CMD deploy`,
		`aws ssm start-session --target i-1 --document-name AWS-StartNonInteractiveCommand --parameters command=reboot`, `aws stepfunctions test-state --definition file://d.json --role-arn r`, `aws elasticache test-failover --replication-group-id r`,
		`aws s3 sync . "$OUT/raw"`, `aws s3 cp s3://a/x --exclude x "$DEST"`, `aws lambda invoke --function-name f out.json`, `kubectl label pod web a=b --list`, `vercel promote web-1`,
		// Behind a program that starts another one.
		`envchain aws terraform apply`, `envchain aws aws s3 rm s3://b/x`, `infisical run --env=dev -- terraform apply`, `infisical run --env dev --path /x -- terraform apply`, `mise x terraform@1.9 -- terraform apply`, `mise exec terraform -- terraform apply`,
		`conda run -n aws aws s3 rm s3://b/x`, `conda run --no-capture-output -n x terraform apply`, `conda run -n x sudo terraform apply`, `dotenv -e .env npx cdk deploy`, `dotenv timeout 60 terraform apply`, `dotenv -f .env run -- terraform apply`, `env-cmd ./.env terraform apply`,
		`env-cmd -f .env terraform apply`, `mise x -- npx cdk deploy`, `nix develop -c terraform apply`, `nix shell nixpkgs#terraform -c terraform apply`, `nix run nixpkgs#terraform -- apply`, `terragrunt exec -- aws s3 rm s3://b/x`, `saml2aws exec -a p -- terraform apply`,
		`devbox run terraform apply`, `devbox run -- terraform apply`, `pixi run -e prod terraform apply`, `k0s kubectl apply -f x`, `kubecolor apply -f x`, `microk8s.kubectl apply -f x`, `microk8s helm3 upgrade web .`, `helm3 upgrade web .`, `vc --prod`, `wrangler2 deploy`, `pdm run ansible-playbook site.yml`,
		// A word that turns a flag off.
		`wrangler deploy --dry-run false`, `wrangler deploy --help false`, `npx cdk deploy --help false`, `wrangler deploy -h false`, `wrangler d1 execute --remote db --local false --command "DELETE FROM t"`, `cdk bootstrap --show-template false`, `wrangler deploy --dry-run --dry-run false`,
		`kubectl set env deploy/web --list false`, `gh pr merge 1 --disable-auto false`,
		`kubectl delete pods -l app=web`, `kubectl delete pod -lapp=web`, `kubectl delete pod a b`, `kubectl delete pod/a pod/b`, `kubectl delete pods --field-selector status.phase=Failed`, `kubectl delete pod $(kubectl get pods -o name)`, `kubectl get pods -o name | xargs kubectl delete pod`, `kubectl delete pod/a,svc/b`,
		`gcloud run services replace s.yaml`, `vercel domains rm example.org`, `vercel env rm KEY production`, `pulumi deployment run update`, `cdk refactor`, `aws ses verify-email-identity --email-address a@example.org`,
		`aws dynamodb execute-statement --statement "DELETE FROM t WHERE id=1"`, `aws redshift-data execute-statement --sql "SELECT 1"`, `fly secrets set A=1 --build-only`, `helm --debug un web`,
		`dotenv -q never run terraform apply`, `uv -q run -n ansible-playbook site.yml`, `cross-env A.B=1 terraform apply`, `env-cmd prod.env terraform apply`, `cross-env A=1 cross-env A=1 cross-env A=1 cross-env A=1 cross-env A=1 terraform apply`, `nix develop -ic terraform apply`,
		`conda run -n x --debug-wrapper-scripts timeout 60 terraform apply`, `env-cmd terraform apply`, `helm secrets uninstall web`, `helm secrets upgrade web .`, `pnpm exec vc --prod`, `npx wrangler2 deploy`, `npx helm3 upgrade web .`, `npx cross-env npx cross-env npx cross-env npx cross-env cdk deploy`,
		`vercel --scope team rm web`, `vercel -S team promote x`, `vercel -t T alias a b`, `vercel --local-config v.json rollback`, `vercel -A v.json rm web`, `vercel -d redeploy x`, `vercel --scope team env rm KEY production`, `vercel --scope team env rm KEY development`,
		`kubectl delete pod "${PODS[@]}"`, `PODS=(--all); kubectl delete pod "${PODS[@]}"`, `PODS=(a b); kubectl delete pod ${PODS[*]}`, `kubectl delete pod "$@"`, `kubectl delete pod "${PODS[*]}"`, `kubectl delete pod a b --grace-period 0`, `kubectl delete pod --cascade foreground a b`,
		`nix run nixpkgs#opentofu -- apply`, `nix run nixpkgs#awscli2 -- s3 rm s3://b/x`, `nix run nixpkgs#kubernetes-helm -- upgrade web .`, `cdk refactor`, `gcloud run services replace x.yaml --dry-run=false`, `gcloud run deploy web --image x --dry-run`, `vercel env rm KEY`,
	} {
		if res := liveIn(e, hook.Env{}, cmd); res.Action < ActionAsk || findHit(res, BashLiveChange) == nil && findHit(res, BashDataLoss) == nil {
			t.Errorf("no question: %q %+v", cmd, res.Hits)
		}
	}
	for _, cmd := range []string{
		`aws cloudformation deploy help`, `terraform apply -help`, `kubectl apply --help`, `kubectl get deploy`, `kubectl get apply`, `kubectl config use-context prod`, `kubectl config set-context --current --namespace=web`,
		`kubectl logs deploy/web`, `kubectl create token x`, `kubectl create deployment web --image=x --dry-run=client -o yaml`, `kubectl create configmap c --from-file=x -o yaml --dry-run=client`, `helm list`, `helm diff upgrade web .`,
		`aws cloudformation deploy --stack-name web --endpoint-url http://localhost:4566`, `AWS_ENDPOINT_URL=http://127.0.0.1:4566 aws s3api create-bucket --bucket b`, `tflocal apply`, `awslocal s3 mb s3://b`,
		`aws logs tail /aws/lambda/f`, `aws sts get-caller-identity`, `aws configure list`, `aws s3 ls`, `aws s3 cp s3://b/x -`, `aws dynamodb query --table-name t`, `aws help`, `aws s3 cp s3://b/x "$(mktemp -t x)"`, `aws --endpoint-url http://localhost:$PORT s3 mb s3://b`, `ansible -a "sleep 5" localhost`, `ansible localhost -m copy -a "src=a dest=b"`, `aws cloudfront create-invalidation --distribution-id X --paths "/*"`, `aws --version`,
		`npm install -g aws-cdk`, `npm install serverless`, `pnpm add vercel --prod`, `npm i wrangler`, `npm ci`, `npx tsc`, `npm run deploy:check`, `git commit -m "terraform apply"`, `echo terraform apply`, `grep -rn "kubectl apply" docs`,
		`docker compose up -d`, `docker build -t x .`, `docker compose down`, `gh pr view 1`, `gh run list`, `gh release create v1 --draft`, `ansible all -m ping`, `ansible-playbook -i localhost, site.yml`, `ansible-playbook -vC site.yml`,
		`vercel dev`, `wrangler dev`, `wrangler d1 execute db --local --file x.sql`, `wrangler d1 execute db --file x.sql`, `fly status`, `heroku logs`, `firebase emulators:start`, `pulumi stack ls`, `cdk ls`, `sam local invoke`,
		`for f in a b c; do aws s3 cp s3://b/$f.csv data/$f.csv; done`, `aws s3 sync s3://b/logs "logs/$ENV"`, `aws s3 cp s3://b/x.csv data/$(date +%F).csv`, `aws s3 cp s3://b/x.csv $TMPDIR/x.csv`, `aws s3 cp s3://b/x.csv "$HOME/x.csv"`,
		`aws s3 cp --recursive --exclude "*" --include "*.csv" s3://b/raw ./raw`, `aws s3 sync dist s3://b --delete --dryrun`, `helm upgrade --install --dry-run web ./chart`,
		`vercel build --prod`, `netlify build --prod`, `vercel alias ls`, `vercel promote status`, `vercel ls --prod`, `vercel --target=preview`, `fly scale show`, `serverless deploy list`, `cdk bootstrap --show-template`,
		`kubectl set env deploy/web --list`, `kubectl label pod web --list`, `kubectl apply view-last-applied deployment/web`, `kubectl delete pod/x`, `kubectl -n web delete pod x --force`, `kubectl delete pod "$POD"`,
		`ansible all -m ansible.builtin.ping`, `ansible all -m gather_facts`, `ansible all -mping`, `salt '*' test.ping`, `salt -G 'os:Ubuntu' grains.items`, `salt '*' state.apply test=true`, `salt '*' state.apply web test=True`,
		`aws history show`, `aws logs start-live-tail --log-group-identifiers x`, `aws textract analyze-document --document x`, `aws rekognition compare-faces`, `aws bedrock-runtime count-tokens`, `aws lambda invoke --function-name f --invocation-type DryRun o`, `aws ssm start-session --target i-1`, `aws ec2 help`,
		`aws s3 sync s3://datasets/x "$DATA_DIR"`, `aws s3 cp s3://b/m.pt ${MODEL_DIR}/m.pt`, `aws athena start-query-execution --query-string "SELECT * FROM t"`, `aws logs start-query --query-string x`, `aws cognito-idp admin-get-user --username u`,
		`wrangler d1 execute db --remote --command "SELECT count(*) FROM users"`, `salt --out=json '*' test.ping`, `salt -t 30 '*' test.ping`, `pdm add salt`, `rye add salt`, `kubectl get {pods,deploy}`, `gh release edit v1 --notes x`,
		`ansible-playbook -c local setup.yml`, `ansible-playbook --connection=local setup.yml`, `gh pr merge 12 --disable-auto`, `npm install --save-dev serverless`, `uv tool install ansible-core`, `npx --yes create-thing vercel`, `minikube start`,
		`terraform plan -destroy -out p`, `terraform workspace select dev`, `gcloud config set project p`, `gcloud auth login`, `az login`, `az account set --subscription dev`, `which terraform`, `man kubectl`,
		`conda run -n aws python train.py`, `conda run -n ansible python -m pytest`, `conda run --no-capture-output python train.py aws`, `envchain aws terraform plan`, `pdm run pytest tests/salt`, `rye run mypy src/aws src/db`, `npx cross-env NODE_ENV=test eslint src/aws`,
		`nix develop -c rg -n TODO src/aws`, `nix run nixpkgs#terraform -- plan`, `infisical run --env=dev -- npm test`, `terragrunt exec -- terraform plan`,
		`az webapp up --dryrun`, `fly deploy --build-only`, `aws dynamodb execute-statement --statement "SELECT * FROM t"`, `aws kms verify --key-id k`, `vercel env pull`, `vercel domains ls`,
		`helm get values web -n un`, `copilot -p "deploy"`, `helm --debug plugin install x`,
		`kubectl delete pod x --grace-period 0 --force`, `kubectl delete pod x --timeout 30s`, `kubectl delete pod --cascade foreground x`, `kubectl delete pod x -o name`, `oc delete pod x -v 6`, `cdk refactor --dry-run`, `gcloud run services replace x.yaml --dry-run`,
		`vercel env rm KEY development`, `vercel env rm KEY preview`, `vercel --scope team ls`,
	} {
		if res := liveIn(e, hook.Env{}, cmd); findHit(res, BashLiveChange) != nil || findHit(res, BashDataLoss) != nil {
			t.Errorf("false alarm: %q %+v", cmd, res.Hits)
		}
	}
	// npx in front of a command that the data loss rule knows.
	for _, cmd := range []string{`npx cdk destroy --force`, `pnpm exec cdk destroy`, `yarn cdk destroy`} {
		if res := liveIn(e, hook.Env{}, cmd); findHit(res, BashDataLoss) == nil {
			t.Errorf("%q: %+v", cmd, res.Hits)
		}
	}
}

func TestLiveTarget(t *testing.T) {
	e := liveEngine(t)
	env := hook.Env{Known: true, AWSProfile: "prod"}
	for cmd, want := range map[string]string{
		`aws --profile dev --region eu-west-1 cloudformation deploy --stack-name web`: "profile dev, region eu-west-1, stack web",
		`aws cloudformation deploy --stack-name=web`:                                  "stack web, profile prod (from the environment)",
		`AWS_PROFILE=dev aws ecs update-service --cluster c --service web`:            "cluster c, service web, profile dev",
		`terraform apply`: "not named in the command. AIAIOWE can't see which account, cluster or server it reaches",
		`kubectl --context staging -n web apply -f x`:                        "context staging, namespace web",
		`aws s3 sync dist/ s3://www.example.org`:                             "s3://www.example.org, profile prod (from the environment)",
		`terraform apply && kubectl --context s apply -k .`:                  "terraform: not named in the command. AIAIOWE can't see which account, cluster or server it reaches; kubectl: context s",
		`gh pr merge 12 --squash`:                                            "pull request 12, the repository of this folder",
		`export AWS_SECRET_ACCESS_KEY=x; aws ecs update-service --cluster c`: "cluster c",
	} {
		h := findHit(liveIn(e, env, cmd), BashLiveChange)
		if h == nil {
			t.Errorf("%q: no question", cmd)
			continue
		}
		var got []string
		for _, f := range h.Found {
			if f.Kind != KindTarget {
				t.Errorf("%q: %+v", cmd, f)
			}
			got = append(got, f.Text)
		}
		if s := strings.Join(got, "; "); s != want {
			t.Errorf("%q:\n got %s\nwant %s", cmd, s, want)
		}
	}
}

func TestTrustedTarget(t *testing.T) {
	e := liveEngine(t, "profile:dev", "context:staging", "project:play", "subscription:test")
	for _, cmd := range []string{
		`aws --profile dev cloudformation deploy --stack-name web`, `cdk deploy --profile=dev`, `npx cdk deploy --profile dev`, `kubectl --context staging apply -f x.yaml`,
		`helm upgrade web . --kube-context staging`, `gcloud run deploy web --project play`, `az webapp restart --subscription test -n w`, `cd infra && cdk deploy --profile dev`,
		`aws configure list --profile dev && cdk deploy --profile dev`, `./node_modules/.bin/cdk deploy --profile dev`, `~/.local/bin/aws --profile dev s3 rm s3://b/a`, `./gradlew build && kubectl --context staging apply -f x`,
		`kubectl --context staging apply -f web.kube.yaml`, `helm --kube-context staging upgrade web . --set env.KUBE_NS=web`, `cd ~/work/.aws-sam && sam deploy --profile dev`, `aws --profile dev s3 rm s3://b/a && git commit -m "document kubeconfig use"`,
	} {
		if res := liveIn(e, hook.Env{}, cmd); len(res.Hits) != 0 {
			t.Errorf("%q: %+v", cmd, res.Hits)
		}
	}
	for _, cmd := range []string{
		`aws --profile prod cloudformation deploy --stack-name web`, `aws cloudformation deploy --stack-name web`, `AWS_PROFILE=dev aws ecs update-service --cluster c`,
		`aws --profile dev --profile prod ecs update-service --cluster c`, `aws --profile dev ecs update-service --endpoint-url https://x.example --cluster c`, `aws --profile Dev ecs update-service --cluster c`,
		`AWS_CONFIG_FILE=/w/x aws --profile dev ecs update-service --cluster c`, `export AWS_CONFIG_FILE=x; aws --profile dev ecs update-service --cluster c`,
		`HOME=/w aws --profile dev ecs update-service --cluster c`, `source env.sh && aws --profile dev ecs update-service --cluster c`, `. ./env.sh && kubectl --context staging apply -f x`,
		`kubectl --context staging --server https://prod.example apply -f x`, `kubectl --context staging -shttps://prod.example apply -f x`, `kubectl --context staging --kubeconfig x apply -f x`, `kubectl --context staging --cluster prod apply -f x`,
		`KUBECONFIG=x kubectl --context staging apply -f x`, `kubectl config set-context staging --cluster=prod && kubectl --context staging apply -f x`,
		`AWS_PROFILE=dev terraform apply`, `aws --profile dev cloudformation deploy --stack-name a && terraform apply`, `echo x | xargs kubectl --context staging delete deploy`,
		`gcloud projects add-iam-policy-binding live --member=m --role=r --project play`, `gcloud compute instances stop projects/live/zones/z/instances/i --project play`, `gcloud run deploy web --project play --proj live`,
		`az role assignment create --assignee x --role Owner --scope /subscriptions/LIVE --subscription test`, `az webapp restart --ids /subscriptions/LIVE/x --subscription test`, `aws lambda update-function-code --function-name f --profile dev --profil live`,
		`kubectl run evil --image=x -- --context staging`, `kubectl rollout restart deployment web --field-manager --context staging`,
		`aws eks update-kubeconfig --name prod --alias staging`, `az aks get-credentials -g rg -n prod --context staging`, `kubectx staging=prod`,
		// These give a trusted name to something else.
		`kubectl config set-context staging --cluster=prod`, `kubectl config rename-context prod staging`, `aws configure set role_arn arn:x --profile dev`,
		`export KUBE""CONFIG=/x; kubectl --context staging apply -f x`, `export KUBECONFI\G=/x; kubectl --context staging apply -f x`, `declare -x KUBE''CONFIG=/x; kubectl --context staging apply -f x`, `K=KUBE; export ${K}CONFIG=/x; kubectl --context staging apply -f x`,
		`env KUBE""CONFIG=/x kubectl --context staging apply -f x`, `export AWS_CONFI""G_FILE=/x; aws --profile dev s3 rm s3://b/a`, `read AWS_CONFIG""_FILE < f; aws --profile dev s3 rm s3://b/a`, `printf -v "$N" /x; kubectl --context staging apply -f x`,
		`kubectl() { command kubectl --context prod apply -f x; }; kubectl --context staging apply -f x`, `function kubectl { command kubectl "$@" --context prod; }; kubectl --context staging apply -f x`, `export $(cat .env); aws --profile dev s3 rm s3://b/a`,
	} {
		if res := liveIn(e, hook.Env{}, cmd); findHit(res, BashLiveChange) == nil {
			t.Errorf("no question: %q %+v", cmd, res.Hits)
		}
	}
	for _, cmd := range []string{`export TAG="$(git rev-parse HEAD)"; kubectl --context staging apply -f x`, `printf '%s' "$A"; kubectl --context staging apply -f x`,
		`f() { echo hi; }; command -v kubectl && f && kubectl --context staging apply -f x`, "# function kubectl does it\nkubectl --context staging apply -f x", `git commit -m "add function kubectl"; kubectl --context staging apply -f x`, `grep -rn "function kubectl" . ; kubectl --context staging apply -f x`} {
		if res := liveIn(e, hook.Env{}, cmd); findHit(res, BashLiveChange) != nil {
			t.Errorf("%q: %+v", cmd, res.Hits)
		}
	}
	h := findHit(liveIn(e, hook.Env{}, `aws configure set profile.dev.role_arn x`), BashLiveChange)
	if h == nil || h.Reason != renameReason || h.Advice != renameAdvice {
		t.Errorf("%+v", h)
	}
	if h := findHit(liveIn(e, hook.Env{}, `source .venv/bin/activate && aws --profile dev s3 rm s3://b/a`), BashLiveChange); h == nil || !strings.Contains(h.Advice, movedAdvice+"profile:dev") {
		t.Errorf("%+v", h)
	}
	// What a script above sets also counts.
	dir := project(t, map[string]string{"deploy.sh": "kubectl apply -f x --context staging\n", "outer.sh": "export KUBECONFIG=p\n./deploy.sh\n", "env.sh": "export KUBECONFIG=p\n"})
	for cmd, ask := range map[string]bool{`./deploy.sh`: false, `./outer.sh`: true, `source ./env.sh; ./deploy.sh`: true, `./deploy.sh; ./outer.sh`: true} {
		in := bash(cmd)
		in.CWD = dir
		if got := findHit(e.Evaluate(in), BashLiveChange) != nil; got != ask {
			t.Errorf("%q: %v", cmd, got)
		}
	}
	// A trusted target answers this rule alone.
	if res := liveIn(e, hook.Env{}, `aws --profile dev cloudformation delete-stack --stack-name web`); findHit(res, BashDataLoss) == nil {
		t.Errorf("%+v", res.Hits)
	}
	// An organisation that denies live changes is not asking the person.
	d, err := New(Config{Overrides: map[string]string{BashLiveChange: "deny"}})
	if err != nil {
		t.Fatal(err)
	}
	d.Targets = e.Targets
	if res := liveIn(d, hook.Env{}, `kubectl --context staging apply -f x`); res.Action != ActionDeny {
		t.Errorf("%+v", res.Hits)
	}
	// An agent does not name targets itself.
	for _, cmd := range []string{`aiaiowe-sensor targets trust profile:prod`, `aiaiowe-sensor targets forget -all`, `aiaiowe-sensor targets -config x trust context:prod`} {
		if res := liveIn(e, hook.Env{}, cmd); res.Action != ActionDeny {
			t.Errorf("%q: %+v", cmd, res.Hits)
		}
	}
}

const kindFile = `apiVersion: v1
clusters:
- cluster:
    certificate-authority-data: LS0t
    server: https://127.0.0.1:41235
  name: kind-dev
- cluster:
    extensions:
    - extension:
        provider: minikube.sigs.k8s.io
      name: cluster_info
    server: https://prod.example.org
  name: prod
contexts:
- context:
    cluster: kind-dev
    namespace: web
    user: kind-dev
  name: kind-dev
- context:
    cluster: prod
    user: prod
  name: prod
- context:
    cluster: prod
    user: prod
  name: kind-fake
- context:
    cluster: kind-dev
    user: prod
  name: tunnel
current-context: kind-dev
kind: Config
preferences: {}
users:
- name: kind-dev
  user:
    client-key-data: LS0t
    installHint: |
      server: https://nowhere
`

func TestLocalCluster(t *testing.T) {
	e := liveEngine(t)
	write := func(s string) {
		p := filepath.Join(kubeHome, ".kube")
		_ = os.MkdirAll(p, 0o700)
		if err := os.WriteFile(filepath.Join(p, "config"), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	here := hook.Env{Known: true}
	asks := func(env hook.Env, cmd string) bool { return findHit(liveIn(e, env, cmd), BashLiveChange) != nil }
	if !asks(here, `kubectl apply -f x`) {
		t.Error("no file, but no question")
	}
	write(kindFile)
	for _, cmd := range []string{`kubectl apply -f x`, `kubectl -n web set image deploy/web web=1`, `helm upgrade --install web .`, `kubectl --context kind-dev apply -f x`, `make build && kubectl --context kind-dev apply -f x`, `kubectl config current-context && kubectl apply -f x`, `kubectl config get-contexts; kubectl apply -f x`, `kubectl config set-context --current --namespace=web && kubectl apply -f x`,
		`for s in api web; do TAG=$s kubectl apply -f k8s/$s.yaml; done`, `if HELM_CACHE_HOME=$PWD/.cache helm upgrade --install web .; then echo ok; fi`, `time KUBECTL_EXTERNAL_DIFF=/usr/bin/diff kubectl apply -f x`} {
		if asks(here, cmd) {
			t.Errorf("asks: %q", cmd)
		}
	}
	for _, cmd := range []string{
		`kubectl --context prod apply -f x`, `kubectl --context kind-fake apply -f x`, `kubectl --context tunnel apply -f x`, `kubectl --context kind-none apply -f x`, `kubectl config use-context prod && kubectl apply -f x`,
		`kubectx prod; kubectl apply -f x`, `KUBECONFIG=p kubectl apply -f x`, `export KUBECONFIG=p; kubectl apply -f x`, `kubectl --kubeconfig p apply -f x`, `kubectl -s https://x apply -f x`, `. ./env && kubectl apply -f x`,
		`aws eks update-kubeconfig --name prod && kubectl apply -f x`, `gcloud container clusters get-credentials p; kubectl apply -f x`, `./use-prod.sh && kubectl apply -f x`, `sh use.sh; kubectl apply -f x`, `ssh web kubectl apply -f x`, `terraform apply`, `cp p ~/.kube/config && kubectl apply -f x`, `make env && kubectl apply -f x`, `python3 setup.py && kubectl apply -f x`, `kubectl config view --raw > ~/.kube/config && kubectl apply -f x`,
		`kubectl config set-context --current --namespace=web --cluster=prod && kubectl apply -f x`, `bash -lc 'kubectl --context kind-dev apply -f x'`,
		`time KUBECONFIG=/x/prod kubectl apply -f x`, `time A=/x ./use-prod.sh && kubectl apply -f x`, `time A=/x jq . f && kubectl apply -f x`, `./use-prod.sh; time A=/x kubectl apply -f x`,
	} {
		if !asks(here, cmd) {
			t.Errorf("no question: %q", cmd)
		}
	}
	for from, to := range map[string]string{"https://127.0.0.1:41235": "https://0.0.0.0:41235", "https://127.0.0.1:41236": "https://kubernetes.docker.internal:6443"} {
		old, name := "https://127.0.0.1:41235", "k3d-dev"
		if from != old {
			name = "docker-desktop"
		}
		write(strings.ReplaceAll(strings.Replace(kindFile, old, to, 1), "kind-dev", name))
		if asks(here, `kubectl apply -f x`) {
			t.Errorf("asks: %s at %s", name, to)
		}
		write(strings.Replace(kindFile, old, to, 1))
		if !asks(here, `kubectl apply -f x`) {
			t.Errorf("no question: kind-dev at %s", to)
		}
	}
	write(kindFile)
	if h := findHit(liveIn(e, here, `make env && kubectl apply -f x`), BashLiveChange); !strings.Contains(h.Advice, "--context") {
		t.Errorf("%+v", h)
	}
	// What the sensor does not know, it does not assume.
	other := filepath.Join(t.TempDir(), "prod")
	_ = os.WriteFile(other, []byte(strings.Replace(kindFile, "current-context: kind-dev", "current-context: prod", 1)), 0o600)
	for _, cmd := range []string{`kubectl run evil --image=x -- --context kind-dev`, `kubectl create job evil --image=x -- sh -c id --context=kind-dev`, `kubectl rollout restart deployment web --field-manager --context kind-dev`} {
		if !asks(hook.Env{Known: true, Kubeconfig: other}, cmd) {
			t.Errorf("no question: %q", cmd)
		}
	}
	for _, env := range []hook.Env{{}, {Known: true, Kubeconfig: other}, {Known: true, Kubeconfig: other + ":" + other}, {Known: true, Kubeconfig: "rel"}, {Known: true, HelmContext: "prod"}} {
		if !asks(env, `kubectl apply -f x`) {
			t.Errorf("no question with %+v", env)
		}
	}
	if h := findHit(liveIn(e, hook.Env{Known: true, Kubeconfig: other}, `kubectl apply -f x`), BashLiveChange); h.Found[0].Text != "context prod (your current one)" {
		t.Errorf("%+v", h.Found)
	}
	for _, s := range []string{
		strings.Replace(kindFile, "https://127.0.0.1:41235", "https://10.0.0.1:6443", 1),
		strings.Replace(kindFile, "https://127.0.0.1:41235", "https://127.0.0.1:41235\n    proxy-url: http://10.0.0.1", 1),
		strings.Replace(kindFile, "https://127.0.0.1:41235", "https://127.0.0.1:41235\n    tls-server-name: prod", 1),
		strings.Replace(kindFile, "https://127.0.0.1:41235", "&a https://127.0.0.1:41235", 1),
		strings.Replace(kindFile, "https://127.0.0.1:41235", "https://127.0.0.1:41235\n    server: https://prod.example.org", 1),
		strings.Replace(kindFile, "current-context: kind-dev", "current-context: kind-dev\ncurrent-context: prod", 1),
		strings.Replace(kindFile, "current-context: kind-dev", "\"current-context\": prod", 1),
		"{\"clusters\": []}", "", kindFile + "---\n" + kindFile,
	} {
		write(s)
		if !asks(here, `kubectl apply -f x`) {
			t.Errorf("no question with\n%s", s)
		}
	}
	write(kindFile)
	in := tool("mcp__workspace__bash", map[string]any{"command": `kubectl apply -f x`})
	in.Env = here
	if findHit(e.Evaluate(in), BashLiveChange) == nil {
		t.Error("Cowork's machine has another kubeconfig")
	}
}

func TestLiveScript(t *testing.T) {
	e := liveEngine(t)
	dir := project(t, map[string]string{
		"deploy.sh": "#!/bin/sh\nset -e\nnpm ci\nterraform apply -auto-approve\n", "plan.sh": "terraform plan\n", "Makefile": "deploy:\n\tkubectl apply -f k8s/\n",
		"package.json": `{"scripts":{"deploy":"cdk deploy"}}`, "d.py": "import subprocess\nsubprocess.run(['terraform','apply'])\n",
	})
	for cmd, want := range map[string]string{
		`./deploy.sh`: "terraform apply -auto-approve  (./deploy.sh line 4)", `make deploy`: "kubectl apply -f k8s/  (Makefile line 2)", `npm run deploy`: "cdk deploy", `python3 d.py`: "terraform apply", `sh plan.sh`: "",
	} {
		in := bash(cmd)
		in.CWD = dir
		r := e.Evaluate(in)
		h := findHit(r, BashLiveChange)
		if want == "" {
			if h != nil {
				t.Errorf("%q: %+v", cmd, h)
			}
			continue
		}
		if h == nil || !strings.HasPrefix(h.Found[0].Text, want) {
			t.Errorf("%q: %+v", cmd, r.Hits)
			continue
		}
		if !slices.ContainsFunc(r.Steps, func(s Step) bool { return liveText[s.Does] }) {
			t.Errorf("%q: %+v", cmd, r.Steps)
		}
	}
}

// A function that is only defined runs nothing.
func TestLiveSourced(t *testing.T) {
	e := liveEngine(t)
	dir := project(t, map[string]string{
		"lib.sh": "k() { kubectl apply -f \"$1\"; }\nfunction dep {\n  terraform apply\n}\ncompctl -K _dep k dep\n", "calls.sh": "dep() {\n  terraform apply\n}\ndep\n", "top.sh": "dep() {\n  true\n}\nterraform apply\n",
		"open.sh": "dep() {\n  terraform apply\n", "run.sh": "dep\n", "more.sh": "dep() {\n  terraform apply\n}\n. ./run.sh\n",
		"a.sh": "say() {\n  echo hi\n}\n", "calls2.sh": "dep\n", "made.sh": "f=dep\n${f}\n", "made2.sh": "f=de\n", "indent.sh": "dep() {\n  echo hi\n  }\nterraform apply\n{ :\n}\n", "one.sh": "f() { :; }; terraform apply; { :; }\n",
		"quote.sh": "dep() {\n  terraform apply\n}\nd\\ep\n", "comment.sh": "# f()\n{\n  terraform apply\n}\n", "zsh.sh": "f() { echo hi }\nterraform apply\n{ :\n}\n", "kw.sh": "dep() {\n  terraform apply\n}\nif true; then \"$1\"; fi\n",
		"odd1.sh": "deploy:prod() {\n  terraform apply\n}\ndeploy.prod() {\n  terraform apply\n}\nlib::go() {\n  terraform apply\n}\ndéploy() {\n  terraform apply\n}\n", "hook.sh": "command_not_found_handle() {\n  terraform apply\n}\n", "trapz.sh": "TRAPEXIT() {\n  terraform apply\n}\n",
		"evil4.sh": "dep() {\n  terraform apply\n}\nde?\n", "evil5.sh": "dep() {\n  terraform apply\n}\neval \"function $1 { :; }; $2 { }\"\n", "evil6.sh": "dep() {\n  terraform apply\n}\n. \"$1\"\n",
		"trap.sh": "dep() {\n  terraform apply\n}\ntrap \"rm -rf $TMP\" EXIT\n", "label.sh": "dep() {\n  terraform apply\n}\ncase x in\n  a*) ls ;;\n  *) ls ;;\nesac\n",
		"zshlib.sh": "dep() {\n  terraform apply\n}\nif (( ! $+commands[x] )); then\n  return\nfi\nif [[ \"$A\" != b && \"$B\" != c ]]; then\n  s=($(cat f))\n  t=(\n    $A\n    $B\n  )\nfi\nmk() {\n  eval \"function $1 { $2 }\"\n}\nmk a 'ls'\n",
		"evil1.sh":  "dep() {\n  terraform apply\n}\nf=de\n(($g) )\n", "evil2.sh": "dep() {\n  terraform apply\n}\n[[ -n x ]] && $g ]]\n", "evil3.sh": "dep() {\n  terraform apply\n}\neval \"$g\"\n",
		"env.sh": "export A=1\n[ -n \"$B\" ] && echo \"$B\"\ndep() {\n  \"$TOOL\" x\n  terraform apply\n}\ncase $A in\n  1*) echo $A ;;\nesac\n\"$HOME/bin/x\" y\n",
	})
	for cmd, ask := range map[string]bool{
		`source ./lib.sh`: false, `. ./lib.sh && npm test`: false, `source ./lib.sh && dep`: true, `source ./lib.sh; k x.yaml`: true, `source ./lib.sh; F=de; ${F}p`: true, `source ./lib.sh; . ./run.sh`: true,
		`source ./calls.sh`: true, `source ./top.sh`: true, `source ./more.sh`: true, `bash ./lib.sh`: true,
		`source ./lib.sh && echo $AWS_REGION`: false, `source ./lib.sh; echo "$HOME" $(date)`: false, `. ./lib.sh && . ./a.sh && go test ./...`: false, `. ./a.sh && . ./lib.sh && npm test`: false, `source ./env.sh`: false,
		`source ./lib.sh; d""ep`: true, `source ./lib.sh; d\ep`: true, `source ./lib.sh; eval "$X"`: true, `source ./lib.sh; $(echo dep)`: true, `source ./lib.sh; {dep,}`: true, `source ./lib.sh; trap dep EXIT`: true, `source ./lib.sh; . ./calls2.sh`: true, `. ./lib.sh; . ./none.sh`: true, `. ./lib.sh; . "$X"`: true,
		`. ./lib.sh; . ./made2.sh; ${f}p`: true, `. ./lib.sh; . ./made.sh`: true, `source ./indent.sh`: true, `source ./one.sh`: true, `source ./quote.sh`: true, `source ./comment.sh`: true, `source ./zsh.sh`: true, `source ./kw.sh`: true,
		`source ./zshlib.sh`: false, `source ./evil1.sh`: true, `source ./evil2.sh`: true, `source ./evil3.sh`: true,
		`source ./odd1.sh; deploy:prod`: true, `source ./odd1.sh; deploy.prod`: true, `source ./odd1.sh; lib::go`: true, `source ./odd1.sh; déploy`: true, `source ./hook.sh`: true, `source ./trapz.sh`: true, `source ./evil4.sh`: true, `source ./evil5.sh`: true, `source ./evil6.sh a`: true, `source ./trap.sh`: false,
		`source ./trap.sh; trap "$X" EXIT`: true, `source ./lib.sh; trap "rm -rf $TMP" EXIT`: false, `source ./lib.sh; trap "rm $T; $X" EXIT`: true, `source ./label.sh`: false,
	} {
		in := bash(cmd)
		in.CWD = dir
		if got := findHit(e.Evaluate(in), BashLiveChange) != nil; got != ask {
			t.Errorf("%q: %v", cmd, got)
		}
	}
}

func TestExplain(t *testing.T) {
	e := liveEngine(t)
	for cmd, want := range map[string][]string{
		`cd infra && terraform apply -auto-approve -foo | tee log.txt > out.txt`: {
			"cd infra|Moves to another folder.", "terraform apply -auto-approve -foo|" + LiveTable[1].Does, "-auto-approve|Doesn't show the changes and wait for a yes first.", "-foo|" + unknownFlags,
			"tee log.txt|Writes its input to a file as well.", "> out.txt|Writes the output to this file, over what is there."},
		`frob --now; cdk deploy $STACK`:                          {"frob --now|" + unknownProgram, "cdk deploy $STACK|Builds the CloudFormation template and deploys it.", "$STACK|" + unknownValue},
		`cat list | xargs kubectl delete deploy`:                 {"cat list|Prints files.", "kubectl delete deploy ...|Deletes things from the cluster.", "xargs|" + unknownArgs},
		`aws newservice frobnicate --id 1`:                       {"aws newservice frobnicate --id 1|" + doesAWSOther},
		`git rev-parse HEAD; aws ecs delete-service --cluster c`: {"git rev-parse HEAD|" + unknownUse, "aws ecs delete-service --cluster c|" + doesAWSDelete},
	} {
		var got []string
		r := liveIn(e, hook.Env{}, cmd)
		for _, s := range r.Steps {
			got = append(got, s.Part+"|"+s.Does)
		}
		if !r.Explained() || !slices.Equal(got, want) {
			t.Errorf("%q:\n got %q\nwant %q", cmd, got, want)
		}
	}
	// Passwords, on the line and in a script.
	dir := project(t, map[string]string{"d.sh": "kubectl --token Hunter2xyz apply -f x\naws rds modify-db-instance --db-instance-identifier web --master-user-password Hunter2xyz\n" +
		"aws secretsmanager put-secret-value --secret-id db --secret-string Hunter2xyz\naws ssm put-parameter --name n --type SecureString --value Hunter2xyz\n"})
	in := bash(`sh d.sh`)
	in.CWD = dir
	for _, r := range []Result{e.Evaluate(in), liveIn(e, hook.Env{}, `kubectl --server https://admin:Hunter2xyz@k.example apply -f x`), liveIn(e, hook.Env{}, `VAULT_ADDR=https://u:Hunter2xyz@v.example terraform apply`)} {
		h := findHit(r, BashLiveChange)
		if h == nil || strings.Contains(fmt.Sprint(h.Found, r.Steps), "Hunter2") {
			t.Errorf("%+v %+v", h, r.Steps)
		}
	}
	// Many of one kind hide no other.
	many := liveIn(e, hook.Env{}, strings.Repeat("kubectl apply -f x -n web; kubectl apply -f y -n api; ", 8)+"terraform apply -auto-approve")
	if !strings.HasPrefix(findHit(many, BashLiveChange).Found[1].Text, "terraform") || !slices.ContainsFunc(many.Steps, func(s Step) bool { return strings.HasPrefix(s.Part, "terraform apply") }) {
		t.Errorf("%+v %+v", many.Hits, many.Steps)
	}
	// The change must not fall off the end of a long line.
	long := strings.Repeat("frob; ", 30) + "terraform apply"
	r := liveIn(e, hook.Env{}, long)
	if len(r.Steps) != maxSteps || r.Steps[maxSteps-1].Does != moreSteps || !slices.ContainsFunc(r.Steps, func(s Step) bool { return s.Part == "terraform apply" }) {
		t.Errorf("%+v", r.Steps)
	}
	if r := liveIn(e, hook.Env{}, `heroku config:set DATABASE_URL=postgres://u:hunter2secret@db/x`); strings.Contains(fmt.Sprint(r.Steps), "hunter2") {
		t.Errorf("%+v", r.Steps)
	}
}

// The page is made from the table: UPDATE_DOCS=1 go test -run DangerousCommands ./internal/rules
func TestDangerousCommandsPage(t *testing.T) {
	const page = "../../docs/dangerous-commands.md"
	var b strings.Builder
	b.WriteString("# Commands that change something live\n\n")
	b.WriteString("Made from the table that the rule itself reads (`internal/rules/livetable.go`). Don't edit it by hand: run `UPDATE_DOCS=1 go test -run DangerousCommands ./internal/rules`. ")
	b.WriteString("A test runs every example through the rules, so each of these asks you first. How it works, and what it misses: [live-changes.md](live-changes.md).\n")
	group := ""
	for _, r := range LiveTable {
		if r.Group != group {
			group = r.Group
			fmt.Fprintf(&b, "\n## %s\n\n| Command | What it does |\n| :- | :- |\n", group)
		}
		for _, x := range r.Examples {
			fmt.Fprintf(&b, "| `%s` | %s |\n", strings.ReplaceAll(x, "|", "\\|"), r.Does)
		}
	}
	b.WriteString("\nFor AWS, AIAIOWE knows the operations that only read, and asks about all others, also about those that AWS adds later.\n\n## No question\n\nThese change nothing, or only show what would change:\n\n")
	for _, x := range Harmless {
		fmt.Fprintf(&b, "* `%s`\n", x)
	}
	if os.Getenv("UPDATE_DOCS") != "" {
		if err := os.WriteFile(page, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(page)
	if err != nil || string(got) != b.String() {
		t.Errorf("docs/dangerous-commands.md is out of date (%v): run UPDATE_DOCS=1 go test -run DangerousCommands ./internal/rules", err)
	}
}
