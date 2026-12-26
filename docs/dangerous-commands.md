# Commands that change something live

Made from the table that the rule itself reads (`internal/rules/livetable.go`). Don't edit it by hand: run `UPDATE_DOCS=1 go test -run DangerousCommands ./internal/rules`. A test runs every example through the rules, so each of these asks you first. How it works, and what it misses: [live-changes.md](live-changes.md).

## Infrastructure as code

| Command | What it does |
| :- | :- |
| `terraform destroy -auto-approve` | Deletes everything in the state file. |
| `terraform apply -auto-approve` | Changes real infrastructure to match the files: it can create, replace and delete things. |
| `terraform apply tfplan` | Changes real infrastructure to match the files: it can create, replace and delete things. |
| `tofu apply` | Changes real infrastructure to match the files: it can create, replace and delete things. |
| `terragrunt run-all apply` | Changes real infrastructure to match the files: it can create, replace and delete things. |
| `terragrunt destroy-all` | Deletes everything in the state files of several folders. |
| `terraform workspace delete dev` | Deletes the record of what a workspace manages. |
| `terraform state rm aws_db_instance.main` | Changes the record of what Terraform manages. The next apply may create something a second time, or delete it. |
| `terraform import aws_s3_bucket.b my-bucket` | Changes what the next apply does with something that is already running. |
| `terraform force-unlock 1234` | Breaks the lock that stops two applies from running at once. |
| `pulumi destroy --yes` | Deletes everything in the stack. |
| `pulumi up --yes` | Changes real infrastructure to match the code: it can create, replace and delete things. |
| `pulumi stack rm dev` | Changes the record of what Pulumi manages, or stops an update halfway. |
| `cdk destroy --force` | Deletes the stack and what is in it. |
| `npx cdk destroy --force` | Deletes the stack and what is in it. |
| `cdk deploy --require-approval never` | Builds the CloudFormation template and deploys it. |
| `npx cdk deploy` | Builds the CloudFormation template and deploys it. |
| `cdk bootstrap` | Changes stacks, or the resources that CDK itself uses, in the AWS account. |
| `sam deploy --stack-name api` | Deploys a serverless app. |
| `sam delete --stack-name api --no-prompts` | Deletes a serverless app. |
| `serverless deploy --stage prod` | Deploys a serverless app. |
| `serverless remove` | Deletes a serverless app and what it created. |
| `aws cloudformation deploy --template-file t.yaml --stack-name web` | Works out the changes to a CloudFormation stack and makes them at once. |
| `aws cloudformation create-stack --stack-name web --template-body file://t.yaml` | Creates everything in a CloudFormation template. |
| `aws cloudformation update-stack --stack-name web --template-body file://t.yaml` | Changes a CloudFormation stack without showing what will be replaced or deleted. |
| `aws cloudformation execute-change-set --change-set-name c --stack-name web` | Makes the changes in a change set that was prepared earlier. |
| `aws cloudformation delete-stack --stack-name web` | Deletes a CloudFormation stack and what is in it. |
| `aws cloudformation delete-stack-instances --stack-set-name s --accounts 1 --regions eu-west-2 --no-retain-stacks` | Deletes stacks, perhaps in several accounts. |
| `eksctl upgrade cluster --name web` | Creates or changes a Kubernetes cluster on AWS. |
| `eksctl delete cluster --name web` | Deletes a Kubernetes cluster on AWS, or a part of it. |

## Kubernetes and containers

| Command | What it does |
| :- | :- |
| `kubectl delete ns prod` | Deletes a namespace and everything in it. |
| `kubectl delete -f k8s/` | Deletes things from the cluster. |
| `kubectl delete deployment web` | Deletes things from the cluster. |
| `kubectl apply -f k8s/` | Changes what runs in the cluster. |
| `kubectl set image deployment/web web=web:2` | Changes what runs in the cluster. |
| `kubectl patch deployment web -p '{}'` | Changes what runs in the cluster. |
| `kubectl run job --image=busybox` | Starts a new container in the cluster. |
| `kubectl scale deployment web --replicas=0` | Changes how many copies of a service run. None at all stops it. |
| `kubectl rollout restart deployment/web` | Restarts a service, or puts another version of it in place. |
| `kubectl drain node-1` | Moves work off a server in the cluster, or stops new work from landing there. |
| `helm uninstall web` | Removes an installed release from the cluster. |
| `helm upgrade --install web ./chart` | Installs a release in the cluster, or changes one. |
| `helm rollback web 3` | Puts an older version of a release back. |
| `helmfile apply` | Changes every release in the file. |
| `skaffold run` | Changes what runs in the cluster. |
| `argocd app sync web` | Changes an app in the cluster. |
| `docker stack deploy -c stack.yml web` | Changes a service on a Docker Swarm cluster. |
| `kops update cluster --yes` | Creates, changes or deletes a Kubernetes cluster. |

## AWS, direct changes

| Command | What it does |
| :- | :- |
| `aws s3 rm s3://bucket/file` | Deletes files, or a whole bucket, from S3. |
| `aws s3 sync dist/ s3://www.example.org --delete` | Copies or moves files in S3, over those already there. |
| `aws lambda update-function-code --function-name f --zip-file fileb://f.zip` | Replaces the code or settings of a running function. |
| `aws ecs update-service --cluster c --service web --force-new-deployment` | Changes or restarts a running service. |
| `aws rds modify-db-instance --db-instance-identifier db --apply-immediately` | Changes or restarts a database, perhaps with downtime. |
| `aws rds delete-db-snapshot --db-snapshot-identifier s` | Deletes a backup of a database. |
| `aws rds delete-db-instance --db-instance-identifier db --skip-final-snapshot` | Deletes a database. |
| `aws route53 change-resource-record-sets --hosted-zone-id Z --change-batch file://c.json` | Changes DNS, which can take a site or its mail offline. |
| `aws iam attach-role-policy --role-name r --policy-arn arn:aws:iam::aws:policy/AdministratorAccess` | Changes who may do what in the AWS account. |
| `aws ec2 authorize-security-group-ingress --group-id sg-1 --protocol tcp --port 22 --cidr 0.0.0.0/0` | Opens a port in the firewall. |
| `aws ec2 terminate-instances --instance-ids i-1` | Deletes servers. |
| `aws ec2 stop-instances --instance-ids i-1` | Stops or restarts servers. |
| `aws ssm send-command --document-name AWS-RunShellScript --targets Key=tag:env,Values=web` | Runs a command on servers, perhaps on many at once. |
| `aws secretsmanager put-secret-value --secret-id s --secret-string x` | Changes a setting or secret that running code may read. |

## Google Cloud and Azure

| Command | What it does |
| :- | :- |
| `gcloud projects delete p` | Deletes something in Google Cloud. |
| `gcloud run deploy web --image x` | Deploys an app or a template to Google Cloud. |
| `gcloud app deploy` | Deploys an app or a template to Google Cloud. |
| `gcloud container clusters upgrade c` | Changes a running service, server, cluster or its access rights in Google Cloud. |
| `az group delete -n rg --yes` | Deletes something in Azure. A resource group goes with everything in it. |
| `az deployment group create -g rg --template-file main.bicep` | Deploys an app or a template to Azure. |
| `az webapp deploy -g rg -n web --src-path app.zip` | Deploys an app or a template to Azure. |
| `az aks upgrade -g rg -n c` | Changes a running service, server, cluster or its access rights in Azure. |

## Hosting platforms

| Command | What it does |
| :- | :- |
| `vercel --prod` | Deploys to the live site. |
| `vercel deploy --target production` | Deploys to the live site. |
| `netlify deploy --prod` | Deploys to the live site. |
| `vercel promote web-1.vercel.app` | Changes which version the live site shows, or removes one. |
| `vercel env rm API_KEY production` | Removes a setting of the site. The next deploy goes without it. |
| `vercel domains rm example.org` | Removes a domain. A site at that address can stop working. |
| `fly deploy` | Deploys an app. |
| `fly scale count 0` | Changes a running app. |
| `wrangler deploy` | Deploys a Cloudflare worker or site. |
| `npx wrangler deploy` | Deploys a Cloudflare worker or site. |
| `wrangler delete` | Deletes a Cloudflare worker, or its data, or changes a secret that it reads. |
| `wrangler d1 execute db --remote --file x.sql` | Runs SQL on the live database. |
| `firebase deploy` | Deploys an app and its database rules. |
| `heroku config:set KEY=1 -a web` | Changes a running app, which restarts it. |
| `railway up` | Deploys an app, or takes it down. |
| `eb deploy` | Changes an app on AWS Elastic Beanstalk. |
| `copilot svc deploy --name web` | Changes an app on AWS. |
| `amplify push` | Changes an app on AWS Amplify. |

## Pipelines

| Command | What it does |
| :- | :- |
| `gh workflow run deploy.yml` | Starts a pipeline on GitHub. |
| `gh pr merge 12 --squash` | Merges a pull request, which can start a deploy. |
| `gh release create v1.2` | Publishes a release, which can start a deploy. |
| `glab ci run` | Starts a pipeline on GitLab. |
| `glab mr merge 12` | Merges a merge request, which can start a deploy. |

## Servers

| Command | What it does |
| :- | :- |
| `ansible-pull -U https://github.com/example/setup.git` | Downloads a playbook and runs it, normally on this machine. |
| `ansible-playbook -i prod site.yml` | Changes the servers that the playbook and the inventory name. |
| `ansible all -m shell -a reboot` | Runs a module or a command on the servers that it names. |
| `salt '*' state.apply` | Runs a module or a command on the servers that it names. |

## Data

| Command | What it does |
| :- | :- |
| `dropdb prod` | Deletes a database. |
| `redis-cli FLUSHALL` | Empties a Redis server or database. |
| `docker compose down -v` | Stops the containers and deletes their data volumes. |
| `docker-compose down -v` | Stops the containers and deletes their data volumes. |

For AWS, AIAIOWE knows the operations that only read, and asks about all others, also about those that AWS adds later.

## No question

These change nothing, or only show what would change:

* `terraform plan -out tfplan`
* `terraform plan -destroy`
* `terraform validate`
* `terraform show tfplan`
* `pulumi preview`
* `cdk diff`
* `cdk synth`
* `cdk deploy --no-execute`
* `cdk deploy --method=prepare-change-set`
* `aws cloudformation validate-template --template-body file://t.yaml`
* `aws cloudformation create-change-set --stack-name web --change-set-name c --template-body file://t.yaml`
* `aws cloudformation describe-change-set --change-set-name c --stack-name web`
* `aws cloudformation deploy --template-file t.yaml --stack-name web --no-execute-changeset`
* `aws s3 cp s3://b/x .`
* `aws s3 sync dist/ s3://b --dryrun`
* `aws ec2 describe-instances`
* `kubectl get pods`
* `kubectl diff -f k8s/`
* `kubectl apply -f k8s/ --dry-run=server`
* `kubectl delete pod web-1`
* `helm template ./chart`
* `helm upgrade web ./chart --dry-run`
* `az deployment group what-if -g rg --template-file main.bicep`
* `gcloud run services list`
* `vercel`
* `netlify deploy`
* `gh pr list`
* `ansible-playbook --check -i prod site.yml`
