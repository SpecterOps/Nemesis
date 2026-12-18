# Kubernetes Deployment (EKS)

Deploy Nemesis to [Amazon EKS](https://aws.amazon.com/eks/) (Elastic Kubernetes Service) for production cloud deployments, with the same Dapr operator-managed sidecars and KEDA autoscaling as k3d/k3s.

!!! note
    For local development, use [k3d or k3s](kubernetes.md) instead. EKS is intended for persistent cloud deployments where you need AWS-managed infrastructure, auto-scaling node groups, and internet-accessible endpoints.

!!! warning
    EKS incurs AWS charges (~$244/month minimum). See [Cost Management](#cost-management) and always [tear down](#teardown) when done.

## Why EKS?

| Aspect | k3d | k3s | EKS |
|--------|-----|-----|-----|
| Runtime | k3s inside Docker | Native on host | AWS-managed Kubernetes |
| Infrastructure | Local | VM / bare-metal | AWS cloud |
| Cost | Free | Free | ~$300+/month |
| Storage | Local disk | Local disk | EBS (gp3) + EFS (elastic) |
| Load balancer | Docker port mapping | ServiceLB (Klipper) | AWS NLB |
| Node scaling | Manual | Manual | Managed node groups (auto) |
| Best for | Local dev, CI | VMs, production-like | Cloud production, team use |

**System requirements** are the same as k3d/k3s (4 cores, 12+ GB RAM per node, 100 GB disk).

## Prerequisites

### Tools

| Tool | Install |
|------|---------|
| [AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) | See AWS docs |
| [eksctl](https://eksctl.io/installation/) | See Eksctl docs |
| [kubectl](https://kubernetes.io/docs/tasks/tools/) | See K8s docs |
| [Helm](https://helm.sh/) | `curl https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 \| bash` |

Dapr and KEDA are installed automatically via Helm by the setup script.

### AWS Account Setup

You need an AWS account with an IAM user that has programmatic access.

!!! tip
    For anything beyond a trial, sign in through IAM Identity Center instead of an IAM user's access key, and let CI
    assume a role through OIDC: see [AWS access without long-lived keys](#aws-access-without-long-lived-keys).

**1. Create an IAM user (or use an existing one)**

In the [IAM Console](https://console.aws.amazon.com/iam/), create a user with programmatic access. Attach the policy below.

**2. Required IAM permissions**

eksctl needs permissions to create CloudFormation stacks, EC2 instances, EKS clusters, IAM roles, and more. Attach this policy to your IAM user:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "eks:*",
        "ec2:*",
        "elasticfilesystem:*",
        "iam:CreateRole",
        "iam:DeleteRole",
        "iam:AttachRolePolicy",
        "iam:DetachRolePolicy",
        "iam:PutRolePolicy",
        "iam:DeleteRolePolicy",
        "iam:GetRole",
        "iam:GetRolePolicy",
        "iam:PassRole",
        "iam:ListRolePolicies",
        "iam:ListAttachedRolePolicies",
        "iam:CreateInstanceProfile",
        "iam:DeleteInstanceProfile",
        "iam:AddRoleToInstanceProfile",
        "iam:RemoveRoleFromInstanceProfile",
        "iam:GetInstanceProfile",
        "iam:ListInstanceProfilesForRole",
        "iam:CreateOpenIDConnectProvider",
        "iam:DeleteOpenIDConnectProvider",
        "iam:GetOpenIDConnectProvider",
        "iam:ListOpenIDConnectProviders",
        "iam:TagOpenIDConnectProvider",
        "iam:CreatePolicy",
        "iam:DeletePolicy",
        "iam:GetPolicy",
        "iam:ListEntitiesForPolicy",
        "iam:CreateServiceLinkedRole",
        "iam:TagRole",
        "cloudformation:*",
        "autoscaling:*",
        "elasticloadbalancing:*",
        "ssm:GetParameter",
        "logs:*",
        "sts:GetCallerIdentity",
        "sts:DecodeAuthorizationMessage",
        "kms:CreateKey",
        "kms:CreateAlias",
        "kms:DescribeKey",
        "kms:ListAliases"
      ],
      "Resource": "*"
    }
  ]
}
```

!!! tip
    For a quick start, you can use the AWS-managed `AdministratorAccess` policy instead. The policy above is a more restricted alternative for production use.

**3. Create an Access Key**

In user details, click the "Create access key" button, select "Command Line Interface (CLI)", check the confirmation to continue, add a description and then save the Access key and Secret access key for the next step.

**4. Configure the AWS CLI**

```bash
aws configure
# Enter your Access Key ID, Secret Access Key, and default region (e.g., us-east-1)
```

**5. Verify your credentials**

```bash
aws sts get-caller-identity
```

You should see your account ID, user ARN, and user ID.

## Quick Start

```bash
# 1. Create EKS cluster with EBS CSI, EFS CSI, Traefik, Dapr, KEDA
./k8s/scripts/setup-cluster-eks.sh

# 2. Update values-eks.yaml with the NLB hostname printed by the setup script if you didn't select to regenerate values-eks.yaml
#    (edit nemesis.url to match your NLB hostname)

# 3. Deploy Nemesis
./k8s/scripts/deploy.sh install --values k8s/helm/nemesis/values-eks.yaml

# 4. Verify everything is running
./k8s/scripts/verify.sh
```

Access Nemesis at the NLB hostname printed during setup. The setup script generates random credentials and displays them at the end -- save them!

!!! tip
    Like the k3d/k3s deploy script, the EKS setup script generates a random password for the user `nemesis`, so an internet-facing deployment never has guessable credentials. The generated htpasswd entry is written to `values-eks.yaml`.

Get the NLB hostname at any time:

```bash
kubectl get svc traefik -n kube-system -o jsonpath='{.status.loadBalancer.ingress[0].hostname}'
```

## Cluster Configuration

### Instance Types

| Instance | vCPUs | RAM | Monthly Cost | Notes |
|----------|-------|-----|-------------|-------|
| `m7i.large` | 2 | 8 GB | ~$74/node | Minimum viable, tight on resources |
| `m7i.xlarge` | 4 | 16 GB | ~$147/node | **Recommended** (default) |
| `m7i.2xlarge` | 8 | 32 GB | ~$294/node | Production with LLM/monitoring stacks |

Costs are approximate on-demand prices for `us-east-1`. The m7i family (Intel Sapphire Rapids, 4th Gen) offers better price-performance and 10x network throughput vs older m5 instances at a similar price point.

### Node Count

The default is 1 node. The Cluster Autoscaler (installed by the setup script) automatically adds nodes when KEDA scales pods beyond what the current nodes can handle.

- **1 node** (`m7i.xlarge`): Default — autoscales up as needed
- **2 nodes** (`m7i.xlarge`): Avoids cold-start delay when scaling
- **3-4 nodes** (`m7i.xlarge`): Production with headroom for burst traffic

### Environment Variable Overrides

All setup script parameters are configurable via environment variables:

```bash
# Example: 3-node cluster with m5.2xlarge in us-west-2
CLUSTER_NAME=nemesis-prod \
AWS_REGION=us-west-2 \
NODE_TYPE=m7i.2xlarge \
NODE_COUNT=3 \
NODE_MIN=3 \
NODE_MAX=6 \
EKS_VERSION=1.35 \
./k8s/scripts/setup-cluster-eks.sh
```

| Variable | Default | Description |
|----------|---------|-------------|
| `CLUSTER_NAME` | `nemesis` | EKS cluster name |
| `AWS_REGION` | `us-east-1` | AWS region |
| `NODE_TYPE` | `m7i.xlarge` | EC2 instance type for nodes |
| `NODE_COUNT` | `1` | Initial node count |
| `NODE_MIN` | `1` | Minimum nodes (auto-scaling) |
| `NODE_MAX` | `4` | Maximum nodes (auto-scaling) |
| `EKS_VERSION` | `1.36` | Kubernetes version (KEDA 2.21 supports 1.34 - 1.36) |

## Networking and Access

### How It Works

The setup script installs Traefik as a LoadBalancer service with AWS NLB annotations. AWS automatically provisions a Network Load Balancer and assigns it a public hostname.

All Nemesis services are exposed through Traefik IngressRoute CRDs, just like k3d/k3s. The only difference is the entry point: NLB on port 443 instead of localhost:7443.

### Getting the NLB Hostname

```bash
# Get the NLB hostname
kubectl get svc traefik -n kube-system -o jsonpath='{.status.loadBalancer.ingress[0].hostname}'
```

!!! note
    The NLB may take 2-5 minutes to provision after the setup script completes. DNS propagation may add another 1-2 minutes.

### Restricting Access

By default, the NLB is internet-facing. To restrict access to specific IP ranges:

1. Find the NLB in the [EC2 Console > Load Balancers](https://console.aws.amazon.com/ec2/v2/home#LoadBalancers)
2. Go to the NLB's Security tab
3. Edit inbound rules to allow only your IP ranges on ports 443

Alternatively, set the NLB to internal-only:

```bash
# Before running setup, or re-install Traefik with:
helm upgrade traefik traefik/traefik -n kube-system \
  --set "service.annotations.service\\.beta\\.kubernetes\\.io/aws-load-balancer-scheme=internal"
```

### Self-Signed TLS (Default)

The setup script generates a self-signed TLS certificate, just like k3d/k3s. Your browser will show a certificate warning, which is expected.

## Optional: ACM + Route53 for Proper TLS

To use a valid TLS certificate with a custom domain:

**1. Set up a Route53 hosted zone** for your domain in the [Route53 Console](https://console.aws.amazon.com/route53/).

**2. Request an ACM certificate** in the [ACM Console](https://console.aws.amazon.com/acm/) for your domain (e.g., `nemesis.example.com`). Use DNS validation and add the CNAME record to Route53.

**3. Create a CNAME record** in Route53 pointing your domain to the NLB hostname:

```
nemesis.example.com → abc123.elb.us-east-1.amazonaws.com
```

**4. Use NLB TLS termination** by adding the ACM certificate ARN to the Traefik service:

```bash
helm upgrade traefik traefik/traefik -n kube-system \
  --set "service.annotations.service\\.beta\\.kubernetes\\.io/aws-load-balancer-ssl-cert=arn:aws:acm:us-east-1:123456789012:certificate/abc-123" \
  --set "service.annotations.service\\.beta\\.kubernetes\\.io/aws-load-balancer-ssl-ports=443"
```

**5. Update `values-eks.yaml`** with your domain:

```yaml
nemesis:
  url: "https://nemesis.example.com/"
  port: 443
```

Then redeploy: `./k8s/scripts/deploy.sh install --values k8s/helm/nemesis/values-eks.yaml`

## Optional: AWS Managed Services

By default, all infrastructure (PostgreSQL, RabbitMQ, SeaweedFS) runs in-cluster as pods. On EKS, the file store and
the database can instead be Amazon S3 and Amazon RDS for PostgreSQL, without a single static AWS secret: every service
gets its own IAM role through [IAM roles for service accounts](https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html)
(IRSA), reads and writes S3 with it, and logs in to RDS with short-lived
[IAM authentication tokens](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.html).
This is Kubernetes-only (Docker Compose keeps the bundled services). Nothing is migrated: switch on a fresh install.
On an existing release the switch removes the bundled PostgreSQL and SeaweedFS volume claims, and with the `gp3`
class's `Delete` reclaim policy their data, so `deploy.sh install` refuses an upgrade that removes a volume claim
unless it is given `--allow-volume-removal`.

### S3 and RDS with IAM roles (`--managed-data`)

```bash
# 1. Cluster plus the managed data services (CloudFormation stack <cluster>-managed-data)
./k8s/scripts/setup-cluster-eks.sh --managed-data

# 2. Deploy with both overlays
./k8s/scripts/deploy.sh install --values k8s/helm/nemesis/values-eks.yaml \
  --values k8s/helm/nemesis/values-eks-managed-data.yaml
```

`--managed-data` deploys [`k8s/aws/managed-data.cfn.yaml`](https://github.com/SpecterOps/Nemesis/blob/main/k8s/aws/managed-data.cfn.yaml)
into the cluster's VPC (rerun it to update the stack) and writes `values-eks-managed-data.yaml` from the stack's
outputs. That file holds no secret: role ARNs, the bucket, the region, the database's host, port and subnets, the STS
endpoint's addresses, the VPC resolver and the RDS certificate bundle. The stack creates:

- **The bucket**: public access blocked, TLS only, no versioning, incomplete multipart uploads removed after a day.
  Nemesis encrypts every file with its own key (SSE-C), which new buckets block by default since April 2026: the
  bucket allows it explicitly.
- **The database**: RDS for PostgreSQL in the private subnets, encrypted, IAM authentication, automated backups,
  deletion protection, reachable on 5432 from the cluster security group only. Its parameter group carries the bundled
  PostgreSQL's settings (`pg_stat_statements`, terse error logging without failing statements, TCP keepalives) and
  `rds.force_ssl`; every client verifies the server's certificate (`sslmode=verify-full`).
- **An STS interface endpoint** with private DNS (reused if the VPC has one), so pods get credentials inside the VPC.
- **One IAM role per ServiceAccount**, trusting only `system:serviceaccount:nemesis:<name>`: S3 actions as the
  bundled store's per-service identities (titus-scanner only reads; housekeeping only lists and deletes;
  archive-worker reads and writes, never deletes), and
  `rds-db:connect` only for the service's own database user ([Database roles](database_roles.md)), plus `nemesis_api`
  for web-api and agents and `nemesis_dapr` for the pods whose Dapr sidecar loads the state store (file-enrichment,
  document-conversion, archive-worker, agents). archive-worker has no database user of its own: its role may connect
  only as `nemesis_dapr` (see [Network](network.md#the-archive-worker) for what that means for a compromised worker).
  titus-scanner and dotnet-service get none, and folder-watcher (no object store, no database) has no role at all. No
  role may log in as the owner, `nemesis`; a separate role, which only the `db-init` ServiceAccount may assume, logs
  in as the master user.

Settings (environment variables): `MANAGED_DATA_STACK`, `MANAGED_DATA_BUCKET` (default
`<cluster>-files-<account>-<region>`), `MANAGED_DATA_SUBNET_IDS` (default: the subnets tagged
`kubernetes.io/role/internal-elb`), `DB_INSTANCE_CLASS` (`db.m7g.large`), `DB_ALLOCATED_STORAGE` (200 GiB),
`DB_MULTI_AZ` (`false`), `DB_MAX_CONNECTIONS` (1000).

#### What the chart does then

With `storage.s3.auth: iam` and `postgres.mode: rds` (both set by the overlay):

- SeaweedFS, PostgreSQL, PgBouncer and postgres-exporter aren't deployed. No Secret holds an S3 key or a database
  password. Each pod logs in with IAM as its own role (`POSTGRES_USER`; Hasura's token writer as `nemesis_hasura`,
  LiteLLM as `nemesis_litellm`, Phoenix as `nemesis_phoenix`, the agents' Phoenix URL as `nemesis_agents`), never as
  the owner. The Dapr state store logs in as `nemesis_dapr` (its tables in the schema `dapr`, as with the bundled
  database).
- `db-init`, a Job run before every install and upgrade (a Helm hook), creates the roles, the databases and the schema,
  idempotently, as the master user, which logs in with IAM like every other role (it has no password). The services
  are only created once it succeeded, so none starts against a database without its schema. Its egress policy is a
  hook too, so it is in place before the Job's first run.
- Housekeeping's project expunge deletes and checks workflow state in `dapr.dapr_state`, the table Dapr writes to (in
  every mode); the bootstrap lets housekeeping's role read and delete its rows.
- archive-worker is not scaled on demand: KEDA's PostgreSQL scaler logs in with a password, which a database with IAM
  authentication does not have. The overlay sets `autoscaling.archiveWorker.enabled: false` (the render fails
  otherwise), and the worker runs `archiveWorker.replicas` replicas.
- Hasura reads its connection URL, with a fresh token, from a file a sidecar rewrites every 10 minutes (Hasura's
  dynamic secrets); LiteLLM and Phoenix use their own IAM token support.
- The internal resolver forwards exactly two names to the VPC resolver: the regional STS endpoint and the database's
  endpoint. The network policies let the pods with a role reach the STS endpoint's addresses on 443, and the
  database's clients its subnets on 5432; nothing else is opened. See [Network](network.md).
  `setup-cluster-eks.sh` turns on NetworkPolicy enforcement in the VPC CNI add-on (`enableNetworkPolicy`) and stops
  if the node agent is not enforcing; without it the policies are ignored.

The values, for a stack of your own: `aws.region`, `aws.stsEndpointCidrs`, `aws.roleArns.<service>`,
`storage.s3.{auth,endpoint,region,bucket}`, `postgres.mode`, `postgres.rds.{host,port,cidrs,caBundle,bootstrap}`,
`internalDns.upstreamServers`, `autoscaling.archiveWorker.enabled: false` (see `values.yaml`). A missing one fails the
render with its name.

#### Connection limits

There is no pooler in this mode: every pod holds its own connections (its pool of up to 20, and up to 20 for its Dapr
sidecar). At the KEDA maxima that is about 930, so the stack sets `max_connections` to 1000; raise
`DB_MAX_CONNECTIONS` (and the instance class) with the replica maxima. Where that does not scale, a per-pod
[PgDog](https://pgdog.dev/) sidecar logging in to RDS with IAM and pooling sessions is an option; it is not part of
the chart.

#### AWS access without long-lived keys

- **Operators**: sign in through [IAM Identity Center](https://docs.aws.amazon.com/singlesignon/latest/userguide/what-is.html)
  (`aws configure sso`, then `aws sso login`) with a permission set holding the permissions above plus
  `rds:*`, `s3:*` and `iam:ListOpenIDConnectProviders`,
  instead of an IAM user's access key.
- **CI**: assume a role through the CI provider's OIDC identity (for example GitHub Actions'
  `aws-actions/configure-aws-credentials` with `role-to-assume`), with a trust policy scoped to the repository and
  branch. No AWS key is stored in CI.

#### Removing the data

The bucket and the database outlive `teardown-cluster-eks.sh` and `helm uninstall` (the stack retains them; the
database also has deletion protection), and a full teardown stops while the stack exists. Removing them is a separate,
deliberate procedure:

```bash
STACK=nemesis-managed-data REGION=us-east-1
DB=$(aws cloudformation describe-stack-resource --stack-name $STACK --logical-resource-id Database \
  --region $REGION --query StackResourceDetail.PhysicalResourceId --output text)
BUCKET=$(aws cloudformation describe-stacks --stack-name $STACK --region $REGION \
  --query "Stacks[0].Outputs[?OutputKey=='BucketName'].OutputValue" --output text)

# 1. The database: lift deletion protection, delete it with a final snapshot (delete the snapshot later if unwanted)
aws rds modify-db-instance --db-instance-identifier $DB --no-deletion-protection --apply-immediately --region $REGION
aws rds delete-db-instance --db-instance-identifier $DB --final-db-snapshot-identifier $DB-final --region $REGION
aws rds wait db-instance-deleted --db-instance-identifier $DB --region $REGION

# 2. The bucket and every file in it
aws s3 rb s3://$BUCKET --force --region $REGION

# 3. The stack (roles, endpoints, security groups), then the cluster
aws cloudformation delete-stack --stack-name $STACK --region $REGION
aws cloudformation wait stack-delete-complete --stack-name $STACK --region $REGION
./k8s/scripts/teardown-cluster-eks.sh
```

### RabbitMQ to Amazon MQ

Amazon MQ supports RabbitMQ as a broker engine. Create an Amazon MQ broker and update the Dapr pub/sub component connection strings in the Helm chart's `dapr/` templates.

!!! warning
    This requires modifying the Helm chart templates to support external connection strings for the Dapr pub/sub
    components. This is an advanced modification.

### SeaweedFS to S3 with access keys

Any S3-compatible store also works with static keys: create the bucket (Nemesis doesn't create it) and keys that may
read, write, list and delete in it. Then set the object store in a custom values file:

```yaml
# In a custom values file (e.g., values-eks-s3.yaml)
storage:
  backend: s3
  s3:
    endpoint: "https://s3.us-east-1.amazonaws.com"  # the bucket's region
    region: us-east-1
    bucket: "your-nemesis-bucket"
credentials:
  s3:
    accessKey: "YOUR_AWS_ACCESS_KEY"
    secretKey: "YOUR_AWS_SECRET_KEY"
```

The in-cluster SeaweedFS isn't deployed then. The services reach S3 through the egress proxy's storage listener,
which may only reach the endpoint's host, and for an Amazon S3 endpoint the bucket's virtual host
(`<bucket>.s3.<region>.amazonaws.com`), on its port (`egressProxy.allow.storage` and `egressProxy.storagePorts` set
them otherwise). The low-storage banner is off: S3 reports no capacity. On EKS, prefer the IAM roles above.

## Storage

### EBS CSI Driver

The setup script automatically installs the [Amazon EBS CSI driver](https://docs.aws.amazon.com/eks/latest/userguide/ebs-csi.html) and creates a `gp3` StorageClass as the default.

The EKS values overlay (`values-eks.yaml`) uses 10x the base defaults for cloud use:

| Component | Base Default | EKS Default | EBS Cost/month |
|-----------|-------------|-------------|----------------|
| SeaweedFS | 50 Gi | 500 Gi | ~$40 |
| PostgreSQL | 20 Gi | 200 Gi | ~$16 |
| RabbitMQ | 10 Gi | 100 Gi | ~$8 |
| Prometheus | 10 Gi | 100 Gi | ~$8 |
| Loki | 10 Gi | 100 Gi | ~$8 |
| Tempo | 10 Gi | 100 Gi | ~$8 |
| Grafana | 5 Gi | 50 Gi | ~$4 |
| Phoenix | 5 Gi | 50 Gi | ~$4 |

Adjust sizes in `values-eks.yaml` before deploying if you want smaller (cheaper) or larger volumes.

### gp3 vs gp2

The setup script uses `gp3` volumes, which are newer and cheaper than `gp2`:

- **gp3**: $0.08/GB/month, 3,000 baseline IOPS included
- **gp2**: $0.10/GB/month, IOPS scales with volume size

The script removes the default annotation from `gp2` (if present) so that `gp3` is used for all PVCs.

### EFS CSI Driver (Mounted Containers)

The setup script automatically installs the [Amazon EFS CSI driver](https://docs.aws.amazon.com/eks/latest/userguide/efs-csi.html) and creates an encrypted EFS filesystem for large file processing (disk images, ZIPs, etc.).

**What it does:** Nemesis's `folder-watcher` service watches a `/mounted-containers` directory for archives and disk images and imports them (the archive worker mounts it read-only to extract them). On Docker Compose this is a simple bind mount. On EKS, the setup script provisions an AWS EFS filesystem that:

- Supports `ReadWriteMany` so folder-watcher and the archive worker can mount it at once
- Can be mounted from outside the cluster (operators copying large files via NFS or a bastion host)
- Is elastic (no pre-provisioned size needed, you only pay for what you store)
- Is encrypted at rest

**This is automatically enabled** when you run `setup-cluster-eks.sh`. The script creates the EFS filesystem, mount targets in each subnet, a security group allowing NFS access from cluster nodes, and writes the configuration to `values-eks.yaml`.

!!! note
    k3d and k3s deployments are unaffected. The `mountedContainers` feature is disabled by default in `values.yaml` and only enabled in the generated `values-eks.yaml`.

#### How to Use

After deploying to EKS, the `/mounted-containers` directory is mounted inside the folder-watcher pod. To copy files for processing:

**Option 1: kubectl cp (simplest)**

```bash
# Copy a file into the mounted-containers volume
kubectl cp /path/to/disk-image.vmdk folder-watcher-<pod-id>:/mounted-containers/ -n nemesis
```

**Option 2: Mount EFS on a bastion host**

Mount the EFS filesystem on an EC2 instance in the same VPC using the NFS protocol:

```bash
# Get the EFS filesystem ID from values-eks.yaml
grep efsFileSystemId k8s/helm/nemesis/values-eks.yaml

# On the bastion host (install amazon-efs-utils first):
sudo mount -t efs <fs-id>:/ /mnt/efs

# Copy files
cp /path/to/disk-image.vmdk /mnt/efs/
```

folder-watcher picks up an archive or disk image once it has stopped changing for `folderWatcher.env.settleSeconds` (60 seconds) and imports it; other files are left alone.

#### Cleanup Behavior

By default, source files are **deleted** from EFS after successful processing (`cleanupAfterProcessing: true`). This prevents large files from accumulating on the elastic filesystem and driving up EFS costs.

To keep source files for forensic reference or re-processing, set `cleanupAfterProcessing: false` in your values file:

```yaml
mountedContainers:
  enabled: true
  cleanupAfterProcessing: false  # move to completed/ instead of deleting
```

When disabled, processed files are moved to a `completed/` subdirectory within the mounted volume instead of being deleted. You are responsible for manually cleaning up `completed/` to manage EFS storage costs.

#### Verifying EFS is Working

```bash
# Check the PVC is bound
kubectl get pvc mounted-containers -n nemesis

# Check the volume is mounted in folder-watcher
kubectl exec deployment/folder-watcher -n nemesis -- df -h /mounted-containers

# Check folder-watcher's logs
kubectl logs deployment/folder-watcher -n nemesis -c folder-watcher
```

#### Disabling Mounted Containers

If you don't need large file processing, you can disable it by editing `values-eks.yaml` before deploying:

```yaml
mountedContainers:
  enabled: false
```

Or remove the `mountedContainers` section entirely. When disabled, no PVC is created and folder-watcher is not deployed.

#### EFS Costs

EFS pricing is pay-per-use (~$0.30/GB/month for Standard storage class in us-east-1). There is no minimum or pre-provisioned size. An empty filesystem costs nothing. See [EFS Pricing](https://aws.amazon.com/efs/pricing/) for details.

## Cost Management

### Estimated Monthly Costs

| Resource | Cost |
|----------|------|
| EKS control plane | ~$73 |
| 1x m7i.xlarge node (default) | ~$147 |
| EBS storage (80 Gi gp3) | ~$6 |
| EFS (mounted containers) | ~$0 (pay per GB stored) |
| Network Load Balancer | ~$18 base + data |
| **Total (1 node)** | **~$244/month** |

Additional nodes added by the Cluster Autoscaler cost ~$147/month each (m7i.xlarge on-demand).

Costs vary by region. Use the [AWS Pricing Calculator](https://calculator.aws/) for exact estimates.

### Cost Reduction Tips

- **Spot instances**: Add `--spot` to the eksctl node group for up to 70% savings (but nodes can be reclaimed)
- **Smaller instances**: Use `m7i.large` for testing (reduces node cost by ~50%)
- **Single node**: Set `NODE_COUNT=1 NODE_MIN=1` for minimal testing
- **Scheduled scaling**: Scale node group to 0 outside business hours via AWS Console or CLI
- **Reserved instances**: Commit to 1-year or 3-year terms for 30-60% savings on node costs

## Teardown

!!! danger
    Always tear down your EKS cluster when you're done to avoid ongoing AWS charges. A forgotten cluster costs ~$236+/month (more if autoscaled).

```bash
# Full teardown: remove Helm releases, IAM resources, and EKS cluster
./k8s/scripts/teardown-cluster-eks.sh

# Remove only Helm releases, keep the EKS cluster running
./k8s/scripts/teardown-cluster-eks.sh --keep-cluster

# Skip confirmation prompt
./k8s/scripts/teardown-cluster-eks.sh --yes
```

With the managed data services (`--managed-data`), the full teardown stops while their stack exists: the bucket and
the database are never removed with the cluster. See [Removing the data](#removing-the-data).

### Verify No Lingering Resources

After teardown, verify no AWS resources remain:

```bash
# Check for orphaned EBS volumes
aws ec2 describe-volumes --region us-east-1 \
  --filters Name=tag-key,Values=kubernetes.io/cluster/nemesis \
  --query 'Volumes[].{ID:VolumeId,State:State,Size:Size}' --output table

# Check for orphaned EFS filesystems
aws efs describe-file-systems --region us-east-1 \
  --query "FileSystems[?Tags[?Key=='kubernetes.io/cluster/nemesis']].{ID:FileSystemId,State:LifeCycleState,Name:Name}" --output table

# Check for orphaned load balancers
aws elbv2 describe-load-balancers --region us-east-1 \
  --query 'LoadBalancers[?contains(LoadBalancerName, `nemesis`)].{Name:LoadBalancerName,DNS:DNSName}' --output table

# Check CloudFormation stacks
aws cloudformation list-stacks --region us-east-1 \
  --query 'StackSummaries[?contains(StackName, `nemesis`) && StackStatus!=`DELETE_COMPLETE`].{Name:StackName,Status:StackStatus}' --output table
```

If you find orphaned EBS volumes, delete them manually:

```bash
aws ec2 delete-volume --volume-id vol-0123456789abcdef0 --region us-east-1
```

## Operations

Operations are the same as k3d/k3s. See the [Kubernetes Deployment](kubernetes.md#operations) guide for details.

### Check Status

```bash
kubectl get pods -n nemesis
kubectl get svc -n nemesis
./k8s/scripts/deploy.sh status
```

### View Logs

```bash
kubectl logs -f deployment/web-api -n nemesis
kubectl logs -f deployment/file-enrichment -n nemesis
kubectl logs -f deployment/file-enrichment -c daprd -n nemesis  # Dapr sidecar
```

### Run Helm Tests

```bash
helm test nemesis -n nemesis
```

## Troubleshooting

### Nodes not joining / NotReady

Check the node group status in the AWS Console (EKS > Clusters > nemesis > Compute). Common causes:

- **IAM permissions**: The node IAM role may be missing permissions. eksctl normally handles this, but verify the role exists.
- **Subnet capacity**: The VPC subnets may not have enough IP addresses. eksctl creates a new VPC by default.

```bash
kubectl get nodes
kubectl describe node <node-name>
```

### Mounted-containers PVC stuck in Pending

The `mounted-containers` PVC uses the EFS CSI driver (not EBS). If it's stuck in Pending:

```bash
# Check if the EFS CSI driver pods are running
kubectl get pods -n kube-system -l app.kubernetes.io/name=aws-efs-csi-driver

# Check the EFS CSI driver addon status
aws eks describe-addon --cluster-name nemesis --addon-name aws-efs-csi-driver --region us-east-1

# Check the efs-sc StorageClass exists and has the correct fileSystemId
kubectl get storageclass efs-sc -o yaml

# Verify EFS mount targets are available
aws efs describe-mount-targets --file-system-id <fs-id> --region us-east-1
```

Common causes:

- **EFS CSI driver not installed**: Re-run `setup-cluster-eks.sh` (it's idempotent)
- **Security group misconfigured**: The `efs-<cluster-name>` security group must allow TCP 2049 from the cluster security group
- **Mount targets not ready**: Mount targets take 1-2 minutes to become available after creation

### EBS PVCs stuck in Pending

Almost always caused by a missing or broken EBS CSI driver:

```bash
# Check if the EBS CSI driver pods are running
kubectl get pods -n kube-system -l app.kubernetes.io/name=aws-ebs-csi-driver

# Check the EBS CSI driver addon status
aws eks describe-addon --cluster-name nemesis --addon-name aws-ebs-csi-driver --region us-east-1

# Check the gp3 StorageClass exists
kubectl get storageclass
```

If the driver is missing, re-run the setup script (it's idempotent):

```bash
./k8s/scripts/setup-cluster-eks.sh
```

### Image pull errors from ghcr.io

EKS nodes pull images from the internet by default. If pulls fail:

- Verify the nodes have internet access (NAT Gateway in the VPC)
- Check if ghcr.io is accessible: `kubectl run test --image=ghcr.io/specterops/nemesis/web-api:latest --restart=Never`
- For private registries, add `imagePullSecrets` to the namespace

### LoadBalancer stuck in Pending

The Traefik LoadBalancer service creates an AWS NLB. If it stays in Pending:

```bash
kubectl describe svc traefik -n kube-system
```

Common causes:

- **Subnet tags missing**: eksctl normally tags subnets, but verify the public subnets have `kubernetes.io/role/elb=1`
- **IAM permissions**: The cluster needs permissions to create load balancers
- **Quota limits**: Check your NLB quota in the AWS Console (Service Quotas)

### eksctl timeouts (CloudFormation)

Cluster creation takes 15-20 minutes. If it times out:

```bash
# Check CloudFormation stack status
aws cloudformation describe-stacks --region us-east-1 \
  --query 'Stacks[?contains(StackName, `nemesis`)].{Name:StackName,Status:StackStatus}'

# View stack events for error details
aws cloudformation describe-stack-events --region us-east-1 \
  --stack-name eksctl-nemesis-cluster \
  --query 'StackEvents[?ResourceStatus==`CREATE_FAILED`].{Resource:LogicalResourceId,Reason:ResourceStatusReason}'
```

Common causes:

- **Region capacity**: Try a different region or instance type
- **Service quotas**: Check VPC, EIP, and EC2 instance limits in AWS Service Quotas
- **IAM permissions**: Verify your user has the permissions listed in [Prerequisites](#prerequisites)
