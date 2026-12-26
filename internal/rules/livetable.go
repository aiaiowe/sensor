// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import "strings"

// LiveRow is a kind of command that changes something that is running. The
// rule reads this table, and so do the explanation in a question and the page
// docs/dangerous-commands.md (TestDangerousCommandsPage), so the three
// cannot disagree.
type LiveRow struct {
	Group string
	Tools string   // names of the program, separated by spaces
	Verbs []string // words that follow it; none means any use of the program
	Needs []string // flags without which the command is harmless
	// Loss: the older rule on data loss (infra) decides about these, and the
	// row only explains them.
	Loss     bool
	Does     string
	Examples []string
}

// Groups of the table, in the order of the page.
const (
	groupIaC      = "Infrastructure as code"
	groupCluster  = "Kubernetes and containers"
	groupAWS      = "AWS, direct changes"
	groupClouds   = "Google Cloud and Azure"
	groupHosting  = "Hosting platforms"
	groupPipeline = "Pipelines"
	groupServers  = "Servers"
	groupData     = "Data"
)

// LiveTable: the first row that matches a command explains it.
var LiveTable = []LiveRow{
	{groupIaC, "terraform tofu terragrunt", []string{"destroy", "apply destroy", "run-all destroy", "run destroy", "stack run destroy"}, nil, true,
		"Deletes everything in the state file.", []string{"terraform destroy -auto-approve"}},
	{groupIaC, "terraform tofu terragrunt", []string{"apply", "run-all apply", "run apply", "stack run apply", "apply-all"}, nil, false,
		"Changes real infrastructure to match the files: it can create, replace and delete things.",
		[]string{"terraform apply -auto-approve", "terraform apply tfplan", "tofu apply", "terragrunt run-all apply"}},
	{groupIaC, "terragrunt", []string{"destroy-all"}, nil, false, "Deletes everything in the state files of several folders.", []string{"terragrunt destroy-all"}},
	{groupIaC, "terraform tofu terragrunt", []string{"workspace delete"}, nil, false, "Deletes the record of what a workspace manages.", []string{"terraform workspace delete dev"}},
	{groupIaC, "terraform tofu terragrunt", []string{"state rm", "state mv", "state push", "state replace-provider"}, nil, false,
		"Changes the record of what Terraform manages. The next apply may create something a second time, or delete it.",
		[]string{"terraform state rm aws_db_instance.main"}},
	{groupIaC, "terraform tofu terragrunt", []string{"import", "taint", "untaint", "refresh"}, nil, false,
		"Changes what the next apply does with something that is already running.", []string{"terraform import aws_s3_bucket.b my-bucket"}},
	{groupIaC, "terraform tofu terragrunt", []string{"force-unlock"}, nil, false,
		"Breaks the lock that stops two applies from running at once.", []string{"terraform force-unlock 1234"}},
	{groupIaC, "pulumi", []string{"destroy"}, nil, true, "Deletes everything in the stack.", []string{"pulumi destroy --yes"}},
	{groupIaC, "pulumi", []string{"up", "update", "watch", "deployment run"}, nil, false,
		"Changes real infrastructure to match the code: it can create, replace and delete things.", []string{"pulumi up --yes"}},
	{groupIaC, "pulumi", []string{"refresh", "import", "cancel", "stack rm", "stack import", "state delete"}, nil, false,
		"Changes the record of what Pulumi manages, or stops an update halfway.", []string{"pulumi stack rm dev"}},
	{groupIaC, "cdk", []string{"destroy"}, nil, true, "Deletes the stack and what is in it.", []string{"cdk destroy --force", "npx cdk destroy --force"}},
	{groupIaC, "cdk", []string{"deploy"}, nil, false, "Builds the CloudFormation template and deploys it.",
		[]string{"cdk deploy --require-approval never", "npx cdk deploy"}},
	{groupIaC, "cdk", []string{"watch", "import", "rollback", "bootstrap", "gc", "refactor"}, nil, false, "Changes stacks, or the resources that CDK itself uses, in the AWS account.", []string{"cdk bootstrap"}},
	{groupIaC, "sam", []string{"deploy", "sync"}, nil, false, "Deploys a serverless app.", []string{"sam deploy --stack-name api"}},
	{groupIaC, "sam", []string{"delete"}, nil, false, "Deletes a serverless app.", []string{"sam delete --stack-name api --no-prompts"}},
	{groupIaC, "serverless sls", []string{"deploy", "rollback"}, nil, false, "Deploys a serverless app.", []string{"serverless deploy --stage prod"}},
	{groupIaC, "serverless sls", []string{"remove"}, nil, false, "Deletes a serverless app and what it created.", []string{"serverless remove"}},
	{groupIaC, "aws", []string{"cloudformation deploy"}, nil, false, "Works out the changes to a CloudFormation stack and makes them at once.",
		[]string{"aws cloudformation deploy --template-file t.yaml --stack-name web"}},
	{groupIaC, "aws", []string{"cloudformation create-stack", "cloudformation create-stack-instances", "cloudformation create-stack-set"}, nil, false,
		"Creates everything in a CloudFormation template.", []string{"aws cloudformation create-stack --stack-name web --template-body file://t.yaml"}},
	{groupIaC, "aws", []string{"cloudformation update-stack", "cloudformation update-stack-set", "cloudformation update-stack-instances"}, nil, false,
		"Changes a CloudFormation stack without showing what will be replaced or deleted.", []string{"aws cloudformation update-stack --stack-name web --template-body file://t.yaml"}},
	{groupIaC, "aws", []string{"cloudformation execute-change-set"}, nil, false, "Makes the changes in a change set that was prepared earlier.",
		[]string{"aws cloudformation execute-change-set --change-set-name c --stack-name web"}},
	{groupIaC, "aws", []string{"cloudformation delete-stack"}, nil, true, "Deletes a CloudFormation stack and what is in it.", []string{"aws cloudformation delete-stack --stack-name web"}},
	{groupIaC, "aws", []string{"cloudformation delete-stack-instances", "cloudformation delete-stack-set"}, nil, false, "Deletes stacks, perhaps in several accounts.",
		[]string{"aws cloudformation delete-stack-instances --stack-set-name s --accounts 1 --regions eu-west-2 --no-retain-stacks"}},
	{groupIaC, "eksctl", []string{"create", "upgrade", "scale", "update", "replace"}, nil, false, "Creates or changes a Kubernetes cluster on AWS.", []string{"eksctl upgrade cluster --name web"}},
	{groupIaC, "eksctl", []string{"delete"}, nil, false, "Deletes a Kubernetes cluster on AWS, or a part of it.", []string{"eksctl delete cluster --name web"}},

	{groupCluster, "kubectl oc", []string{"delete ns", "delete namespace", "delete namespaces"}, nil, true, "Deletes a namespace and everything in it.", []string{"kubectl delete ns prod"}},
	{groupCluster, "kubectl oc", []string{"delete"}, nil, false, "Deletes things from the cluster.", []string{"kubectl delete -f k8s/", "kubectl delete deployment web"}},
	{groupCluster, "kubectl oc", []string{"apply", "create", "replace", "patch", "edit", "set", "label", "annotate", "taint", "expose", "autoscale"}, nil, false,
		"Changes what runs in the cluster.", []string{"kubectl apply -f k8s/", "kubectl set image deployment/web web=web:2", "kubectl patch deployment web -p '{}'"}},
	{groupCluster, "kubectl oc", []string{"run"}, nil, false, "Starts a new container in the cluster.", []string{"kubectl run job --image=busybox"}},
	{groupCluster, "kubectl oc", []string{"scale"}, nil, false, "Changes how many copies of a service run. None at all stops it.", []string{"kubectl scale deployment web --replicas=0"}},
	{groupCluster, "kubectl oc", []string{"rollout restart", "rollout undo", "rollout pause", "rollout resume"}, nil, false, "Restarts a service, or puts another version of it in place.",
		[]string{"kubectl rollout restart deployment/web"}},
	{groupCluster, "kubectl oc", []string{"drain", "cordon", "uncordon", "adm drain", "adm cordon", "adm uncordon"}, nil, false, "Moves work off a server in the cluster, or stops new work from landing there.", []string{"kubectl drain node-1"}},
	{groupCluster, "helm", []string{"uninstall", "delete", "del", "un", "secrets uninstall", "secrets delete", "secrets del", "secrets un"}, nil, true, "Removes an installed release from the cluster.", []string{"helm uninstall web"}},
	{groupCluster, "helm", []string{"install", "upgrade", "secrets install", "secrets upgrade"}, nil, false, "Installs a release in the cluster, or changes one.", []string{"helm upgrade --install web ./chart"}},
	{groupCluster, "helm", []string{"rollback"}, nil, false, "Puts an older version of a release back.", []string{"helm rollback web 3"}},
	{groupCluster, "helmfile", []string{"apply", "sync", "destroy", "delete"}, nil, false, "Changes every release in the file.", []string{"helmfile apply"}},
	{groupCluster, "skaffold", []string{"run", "dev", "deploy", "delete"}, nil, false, "Changes what runs in the cluster.", []string{"skaffold run"}},
	{groupCluster, "argocd", []string{"app sync", "app rollback", "app set", "app delete", "app create"}, nil, false, "Changes an app in the cluster.", []string{"argocd app sync web"}},
	{groupCluster, "docker", []string{"stack deploy", "stack up", "stack rm", "service update", "service rm", "service scale", "service create", "service rollback"}, nil, false,
		"Changes a service on a Docker Swarm cluster.", []string{"docker stack deploy -c stack.yml web"}},
	{groupCluster, "kops", []string{"update cluster", "rolling-update cluster", "delete cluster", "create cluster"}, []string{"--yes", "-y"}, false, "Creates, changes or deletes a Kubernetes cluster.", []string{"kops update cluster --yes"}},

	{groupAWS, "aws", []string{"s3 rm", "s3 rb"}, nil, false, "Deletes files, or a whole bucket, from S3.", []string{"aws s3 rm s3://bucket/file"}},
	{groupAWS, "aws", []string{"s3 sync", "s3 cp", "s3 mv"}, nil, false, "Copies or moves files in S3, over those already there.", []string{"aws s3 sync dist/ s3://www.example.org --delete"}},
	{groupAWS, "aws", []string{"lambda update-function-code", "lambda update-function-configuration", "lambda publish-version", "lambda update-alias"}, nil, false, "Replaces the code or settings of a running function.",
		[]string{"aws lambda update-function-code --function-name f --zip-file fileb://f.zip"}},
	{groupAWS, "aws", []string{"ecs update-service"}, nil, false, "Changes or restarts a running service.", []string{"aws ecs update-service --cluster c --service web --force-new-deployment"}},
	{groupAWS, "aws", []string{"rds modify-db-instance", "rds modify-db-cluster", "rds reboot-db-instance"}, nil, false, "Changes or restarts a database, perhaps with downtime.",
		[]string{"aws rds modify-db-instance --db-instance-identifier db --apply-immediately"}},
	{groupAWS, "aws", []string{"rds delete-db-snapshot", "rds delete-db-cluster-snapshot"}, nil, false, "Deletes a backup of a database.", []string{"aws rds delete-db-snapshot --db-snapshot-identifier s"}},
	{groupAWS, "aws", []string{"rds delete-db-instance", "rds delete-db-cluster"}, nil, true, "Deletes a database.", []string{"aws rds delete-db-instance --db-instance-identifier db --skip-final-snapshot"}},
	{groupAWS, "aws", []string{"route53 change-resource-record-sets"}, nil, false, "Changes DNS, which can take a site or its mail offline.",
		[]string{"aws route53 change-resource-record-sets --hosted-zone-id Z --change-batch file://c.json"}},
	{groupAWS, "aws", []string{"iam attach-role-policy", "iam attach-user-policy", "iam attach-group-policy", "iam put-role-policy", "iam put-user-policy", "iam put-group-policy", "iam add-user-to-group", "iam create-access-key", "iam update-assume-role-policy"}, nil, false,
		"Changes who may do what in the AWS account.", []string{"aws iam attach-role-policy --role-name r --policy-arn arn:aws:iam::aws:policy/AdministratorAccess"}},
	{groupAWS, "aws", []string{"ec2 authorize-security-group-ingress"}, nil, false, "Opens a port in the firewall.",
		[]string{"aws ec2 authorize-security-group-ingress --group-id sg-1 --protocol tcp --port 22 --cidr 0.0.0.0/0"}},
	{groupAWS, "aws", []string{"ec2 terminate-instances"}, nil, true, "Deletes servers.", []string{"aws ec2 terminate-instances --instance-ids i-1"}},
	{groupAWS, "aws", []string{"ec2 stop-instances", "ec2 reboot-instances"}, nil, false, "Stops or restarts servers.", []string{"aws ec2 stop-instances --instance-ids i-1"}},
	{groupAWS, "aws", []string{"ssm send-command"}, nil, false, "Runs a command on servers, perhaps on many at once.",
		[]string{"aws ssm send-command --document-name AWS-RunShellScript --targets Key=tag:env,Values=web"}},
	{groupAWS, "aws", []string{"secretsmanager put-secret-value", "secretsmanager update-secret", "ssm put-parameter"}, nil, false, "Changes a setting or secret that running code may read.",
		[]string{"aws secretsmanager put-secret-value --secret-id s --secret-string x"}},

	{groupClouds, "gcloud", []string{"delete"}, nil, true, "Deletes something in Google Cloud.", []string{"gcloud projects delete p"}},
	{groupClouds, "gcloud", []string{"app deploy", "run deploy", "functions deploy", "deployments create", "deployments update", "deployments apply"}, nil, false, "Deploys an app or a template to Google Cloud.",
		[]string{"gcloud run deploy web --image x", "gcloud app deploy"}},
	{groupClouds, "gcloud", []string{"services update", "services update-traffic", "services replace", "clusters update", "clusters upgrade", "clusters resize", "instances patch", "instances stop", "instances reset", "add-iam-policy-binding", "remove-iam-policy-binding", "set-iam-policy"}, nil, false,
		"Changes a running service, server, cluster or its access rights in Google Cloud.", []string{"gcloud container clusters upgrade c"}},
	{groupClouds, "az", []string{"delete"}, nil, true, "Deletes something in Azure. A resource group goes with everything in it.", []string{"az group delete -n rg --yes"}},
	{groupClouds, "az", []string{"deployment create", "deployment group create", "deployment sub create", "deployment mg create", "deployment tenant create", "stack group create", "stack sub create", "webapp deploy", "webapp up", "containerapp up"}, nil, false,
		"Deploys an app or a template to Azure.", []string{"az deployment group create -g rg --template-file main.bicep", "az webapp deploy -g rg -n web --src-path app.zip"}},
	{groupClouds, "az", []string{"webapp restart", "webapp stop", "aks upgrade", "aks update", "aks scale", "containerapp update", "vm stop", "vm restart", "vm deallocate", "role assignment create"}, nil, false,
		"Changes a running service, server, cluster or its access rights in Azure.", []string{"az aks upgrade -g rg -n c"}},

	{groupHosting, "vercel", nil, []string{"--prod", "--production", "--target"}, false, "Deploys to the live site.", []string{"vercel --prod", "vercel deploy --target production"}},
	{groupHosting, "netlify ntl", []string{"deploy"}, []string{"--prod", "-p", "--prod-if-unlocked"}, false, "Deploys to the live site.", []string{"netlify deploy --prod"}},
	{groupHosting, "vercel", []string{"promote", "rollback", "alias", "redeploy", "remove", "rm"}, nil, false, "Changes which version the live site shows, or removes one.", []string{"vercel promote web-1.vercel.app"}},
	{groupHosting, "vercel", []string{"env rm", "env remove"}, nil, false, "Removes a setting of the site. The next deploy goes without it.", []string{"vercel env rm API_KEY production"}},
	{groupHosting, "vercel", []string{"domains rm", "domains remove"}, nil, false, "Removes a domain. A site at that address can stop working.", []string{"vercel domains rm example.org"}},
	{groupHosting, "fly flyctl", []string{"deploy"}, nil, false, "Deploys an app.", []string{"fly deploy"}},
	{groupHosting, "fly flyctl", []string{"scale", "secrets set", "secrets unset"}, nil, false, "Changes a running app.", []string{"fly scale count 0"}},
	{groupHosting, "wrangler", []string{"deploy", "publish", "pages deploy", "versions deploy", "rollback"}, nil, false, "Deploys a Cloudflare worker or site.", []string{"wrangler deploy", "npx wrangler deploy"}},
	{groupHosting, "wrangler", []string{"delete", "secret put", "secret delete", "secret bulk", "d1 delete"}, nil, false, "Deletes a Cloudflare worker, or its data, or changes a secret that it reads.", []string{"wrangler delete"}},
	{groupHosting, "wrangler", []string{"d1 execute", "d1 migrations apply"}, []string{"--remote"}, false, "Runs SQL on the live database.", []string{"wrangler d1 execute db --remote --file x.sql"}},
	{groupHosting, "firebase", []string{"deploy"}, nil, false, "Deploys an app and its database rules.", []string{"firebase deploy"}},
	{groupHosting, "heroku", []string{"container:release", "releases:rollback", "rollback", "config:set", "config:unset", "ps:scale", "pipelines:promote", "ps:restart", "restart", "scale"}, nil, false, "Changes a running app, which restarts it.",
		[]string{"heroku config:set KEY=1 -a web"}},
	{groupHosting, "railway", []string{"up", "redeploy", "down"}, nil, false, "Deploys an app, or takes it down.", []string{"railway up"}},
	{groupHosting, "eb", []string{"deploy", "terminate", "swap", "setenv", "scale"}, nil, false, "Changes an app on AWS Elastic Beanstalk.", []string{"eb deploy"}},
	{groupHosting, "copilot", []string{"deploy", "svc deploy", "env deploy", "job deploy", "app delete", "svc delete", "env delete"}, nil, false, "Changes an app on AWS.", []string{"copilot svc deploy --name web"}},
	{groupHosting, "amplify", []string{"push", "publish", "delete"}, nil, false, "Changes an app on AWS Amplify.", []string{"amplify push"}},

	{groupPipeline, "gh", []string{"workflow run", "run rerun"}, nil, false, "Starts a pipeline on GitHub.", []string{"gh workflow run deploy.yml"}},
	{groupPipeline, "gh", []string{"pr merge"}, nil, false, "Merges a pull request, which can start a deploy.", []string{"gh pr merge 12 --squash"}},
	{groupPipeline, "gh", []string{"release create", "release edit"}, nil, false, "Publishes a release, which can start a deploy.", []string{"gh release create v1.2"}},
	{groupPipeline, "glab", []string{"ci run", "ci create", "pipeline run", "pipeline create", "ci retry"}, nil, false, "Starts a pipeline on GitLab.", []string{"glab ci run"}},
	{groupPipeline, "glab", []string{"mr merge", "mr accept"}, nil, false, "Merges a merge request, which can start a deploy.", []string{"glab mr merge 12"}},

	{groupServers, "ansible-pull", nil, nil, false, "Downloads a playbook and runs it, normally on this machine.", []string{"ansible-pull -U https://github.com/example/setup.git"}},
	{groupServers, "ansible-playbook", nil, nil, false, "Changes the servers that the playbook and the inventory name.", []string{"ansible-playbook -i prod site.yml"}},
	{groupServers, "ansible", nil, []string{"-m", "--module-name", "-a", "--args"}, false, "Runs a module or a command on the servers that it names.", []string{"ansible all -m shell -a reboot"}},
	{groupServers, "salt", nil, nil, false, "Runs a module or a command on the servers that it names.", []string{"salt '*' state.apply"}},

	{groupData, "dropdb", nil, nil, true, "Deletes a database.", []string{"dropdb prod"}},
	{groupData, "redis-cli", []string{"FLUSHALL", "FLUSHDB", "flushall", "flushdb"}, nil, true, "Empties a Redis server or database.", []string{"redis-cli FLUSHALL"}},
	{groupData, "docker", []string{"compose down"}, []string{"-v", "--volumes"}, true, "Stops the containers and deletes their data volumes.", []string{"docker compose down -v"}},
	{groupData, "docker-compose", []string{"down"}, []string{"-v", "--volumes"}, true, "Stops the containers and deletes their data volumes.", []string{"docker-compose down -v"}},
}

// Harmless lists commands of the same programs that change nothing, for the
// page and its test.
var Harmless = []string{
	"terraform plan -out tfplan", "terraform plan -destroy", "terraform validate", "terraform show tfplan", "pulumi preview", "cdk diff", "cdk synth",
	"cdk deploy --no-execute", "cdk deploy --method=prepare-change-set",
	"aws cloudformation validate-template --template-body file://t.yaml",
	"aws cloudformation create-change-set --stack-name web --change-set-name c --template-body file://t.yaml",
	"aws cloudformation describe-change-set --change-set-name c --stack-name web",
	"aws cloudformation deploy --template-file t.yaml --stack-name web --no-execute-changeset",
	"aws s3 cp s3://b/x .", "aws s3 sync dist/ s3://b --dryrun", "aws ec2 describe-instances",
	"kubectl get pods", "kubectl diff -f k8s/", "kubectl apply -f k8s/ --dry-run=server", "kubectl delete pod web-1",
	"helm template ./chart", "helm upgrade web ./chart --dry-run", "az deployment group what-if -g rg --template-file main.bicep",
	"gcloud run services list", "vercel", "netlify deploy", "gh pr list", "ansible-playbook --check -i prod site.yml",
}

// treeTools have commands of any depth: gcloud beta container clusters upgrade.
var treeTools = map[string]bool{"gcloud": true, "az": true}

// rehearsals are the flags that make a program only show what it would do.
var rehearsals = map[string][]string{
	"terraform": {"-dry-run"}, "tofu": {"-dry-run"}, "pulumi": {"--preview-only"},
	"cdk": {"--no-execute", "--method=prepare-change-set"}, "gcloud": {"--dry-run"}, "sam": {"--no-execute-changeset"},
	"aws":    {"--dry-run", "--dryrun", "--no-execute-changeset", "--generate-cli-skeleton"},
	"eksctl": {"--dry-run"}, "kubectl": {"--dry-run", "--dry-run=client", "--dry-run=server"}, "oc": {"--dry-run", "--dry-run=client", "--dry-run=server"},
	"helm": {"--dry-run", "--dry-run=client", "--dry-run=server"}, "argocd": {"--dry-run"},
	"wrangler": {"--dry-run", "--local"}, "fly": {"--build-only"}, "flyctl": {"--build-only"}, "firebase": {"--dry-run"}, "az": {"--what-if", "-w"}, "gh": {"--draft", "-d"},
	"ansible-playbook": {"--check", "-C", "--syntax-check", "--list-hosts", "--list-tasks", "--list-tags", "--version"},
	"ansible-pull":     {"--check", "--list-hosts", "--version"},
	"ansible":          {"--check", "-C", "--list-hosts", "--version"},
	"salt":             {"--version", "--versions-report", "test=True", "test=true"},
}

// switches are flags without a value that may stand before a rehearsal flag.
var switches = func() map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(`--install --delete --recursive --quiet --yes --force --wait --atomic --debug --all --all-namespaces --prune --server-side --overwrite
		--record --local --create-namespace --reuse-values --reset-values --cleanup-on-fail --only-show-errors --exact-timestamps --size-only --follow-symlinks --dependency-update
		--force-conflicts --prerelease --generate-notes --latest --skip-crds --devel --verify --verbose --exclusively --hotswap -auto-approve -no-color -compact-warnings`) {
		m[f] = true
	}
	for _, f := range strings.Split("helm -i,helm -u,kubectl -R,oc -R,kubectl -i,kubectl -t,kubectl -it,kubectl -A,oc -A,cdk -v,cdk -f,cdk -e,aws --verbose,az -y,gh -p", ",") {
		m[f] = true
	}
	return m
}()

// awsValueFlags take a value and may stand before the paths of aws s3.
var awsValueFlags = func() map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(`--exclude --include --acl --storage-class --cache-control --content-type --content-disposition --content-encoding --content-language
		--metadata --metadata-directive --expires --sse --sse-kms-key-id --source-region --page-size --request-payer`) {
		m[f] = true
	}
	return m
}()

var saltReads = strings.Fields(`test.ping test.version test.versions grains.items grains.item grains.get grains.ls pillar.items pillar.get pkg.list_pkgs pkg.version
	status.uptime disk.usage service.status network.interfaces network.ip_addrs state.show_highstate state.show_sls state.show_top sys.doc`)

// vercelReads change nothing live, also with --prod.
var vercelReads = strings.Fields(`build list ls inspect logs env pull dev link whoami login logout help open curl`)

// awsReads are the first words of AWS operations that only read, or that call
// a model or a key without changing anything. A person is asked about every
// other operation, also about one that AWS adds later.
var awsReads = strings.Fields(`describe get list head search lookup query scan wait validate estimate detect simulate filter tail ls presign
	select check view preview batch-get batch-describe batch-check transact-get generate decode assume login logout download receive
	encrypt decrypt re-encrypt sign verify invoke-model converse apply-guardrail synthesize-speech translate-text help
	analyze compare retrieve count admin-get admin-list is-authorized batch-is-authorized classify contains recognize calculate geocode reverse-geocode suggest autocomplete
	invoke-endpoint`)

// awsHarmless change no running thing.
var awsHarmless = strings.Fields(`create-change-set delete-change-set package update-kubeconfig create-invalidation put-metric-data start-live-tail start-query stop-query
	test-dns-answer test-event-pattern test-function test-metric-filter`)

// liveValueFlags may stand before the verb, with a value of their own.
var liveValueFlags = func() map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(`--profile --region --endpoint-url --output --query --color --ca-bundle --cli-read-timeout --cli-connect-timeout
		--cli-binary-format -n --namespace --context --kube-context --kubeconfig --cluster --server --user --token --as --as-group --request-timeout
		-s --stack -C --cwd --project --account --subscription -g --resource-group -R --repo -a --app -c --config --stage --env -e --log-level -f --file
		-l --selector --environment --name --host -H --kube-apiserver`) {
		m[f] = true
	}
	return m
}()
