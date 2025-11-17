# AI Code Generator - IaC Security Instructions

## Purpose
This document provides comprehensive guidelines for AI-assisted Infrastructure as Code (IaC) development with security best practices for Terraform, Pulumi, Ansible, AWS CDK, and other IaC tools. Follow these instructions to generate secure, compliant, and production-ready infrastructure code.

---

## General IaC Security Principles

### 1. Least Privilege Access
- Always implement principle of least privilege for IAM roles, policies, and service accounts
- Grant only the minimum permissions required for each resource
- Use resource-specific policies instead of wildcard permissions
- Implement time-bound and condition-based access where applicable

### 2. Secrets Management
- **NEVER** hardcode secrets, passwords, API keys, or sensitive data in IaC code
- Use dedicated secrets management services:
  - AWS Secrets Manager / Systems Manager Parameter Store
  - Azure Key Vault
  - Google Secret Manager
  - HashiCorp Vault
- Reference secrets dynamically at runtime
- Rotate secrets regularly through automation

### 3. Encryption Standards
- Enable encryption at rest for all data stores (databases, storage, disks)
- Enable encryption in transit (TLS/SSL) for all network communications
- Use KMS/CMK for encryption key management
- Enforce minimum TLS version 1.2 or higher
- Use strong encryption algorithms (AES-256, RSA-2048+)

### 4. Network Security
- Implement network segmentation and isolation
- Use private subnets for backend resources
- Restrict inbound traffic to minimum required ports and sources
- Use security groups/network ACLs with explicit deny-by-default rules
- Implement VPC peering or private endpoints instead of public exposure
- Enable VPC flow logs for network monitoring

### 5. Logging and Monitoring
- Enable comprehensive logging for all resources
- Centralize logs to SIEM or log aggregation services
- Implement CloudTrail, Azure Activity Log, or equivalent audit trails
- Set up alerts for security-relevant events
- Retain logs according to compliance requirements (minimum 90 days)

### 6. Compliance and Governance
- Tag all resources with owner, environment, project, and cost center
- Implement resource naming conventions
- Use policy-as-code tools (OPA, Sentinel, Cloud Custodian)
- Enable compliance scanning (AWS Config, Azure Policy, GCP Organization Policies)
- Document compliance mappings (PCI-DSS, HIPAA, SOC2, GDPR)

---

## Terraform Security Best Practices

### State File Security
```hcl
# Use remote backend with encryption
terraform {
  backend "s3" {
    bucket         = "my-terraform-state"
    key            = "prod/terraform.tfstate"
    region         = "us-east-1"
    encrypt        = true
    kms_key_id     = "arn:aws:kms:us-east-1:ACCOUNT:key/KEY-ID"
    dynamodb_table = "terraform-state-lock"
    
    # Enable versioning for state recovery
    versioning     = true
  }
}
```

### Input Validation
```hcl
# Validate inputs with constraints
variable "environment" {
  type        = string
  description = "Environment name"
  
  validation {
    condition     = can(regex("^(dev|staging|prod)$", var.environment))
    error_message = "Environment must be dev, staging, or prod."
  }
}

variable "cidr_blocks" {
  type        = list(string)
  description = "Allowed CIDR blocks"
  
  validation {
    condition     = alltrue([for cidr in var.cidr_blocks : can(cidrhost(cidr, 0))])
    error_message = "All CIDR blocks must be valid."
  }
}
```

### Secure Resource Examples
```hcl
# S3 Bucket with security controls
resource "aws_s3_bucket" "secure_bucket" {
  bucket = "my-secure-bucket"
  
  tags = {
    Environment = var.environment
    Compliance  = "HIPAA"
  }
}

resource "aws_s3_bucket_versioning" "secure_bucket" {
  bucket = aws_s3_bucket.secure_bucket.id
  
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "secure_bucket" {
  bucket = aws_s3_bucket.secure_bucket.id
  
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.bucket_key.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "secure_bucket" {
  bucket = aws_s3_bucket.secure_bucket.id
  
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_logging" "secure_bucket" {
  bucket = aws_s3_bucket.secure_bucket.id
  
  target_bucket = aws_s3_bucket.log_bucket.id
  target_prefix = "s3-access-logs/"
}

# RDS with security controls
resource "aws_db_instance" "secure_db" {
  identifier     = "secure-database"
  engine         = "postgres"
  engine_version = "15.3"
  
  storage_encrypted   = true
  kms_key_id         = aws_kms_key.rds_key.arn
  
  publicly_accessible = false
  
  # Network security
  db_subnet_group_name   = aws_db_subnet_group.private.name
  vpc_security_group_ids = [aws_security_group.db.id]
  
  # Backup and recovery
  backup_retention_period = 30
  backup_window          = "03:00-04:00"
  maintenance_window     = "mon:04:00-mon:05:00"
  
  # Monitoring
  enabled_cloudwatch_logs_exports = ["postgresql", "upgrade"]
  monitoring_interval             = 60
  monitoring_role_arn            = aws_iam_role.rds_monitoring.arn
  
  # Deletion protection
  deletion_protection = true
  skip_final_snapshot = false
  final_snapshot_identifier = "secure-db-final-snapshot"
  
  # IAM authentication
  iam_database_authentication_enabled = true
  
  tags = {
    Environment = var.environment
    Compliance  = "PCI-DSS"
  }
}
```

### Security Group Best Practices
```hcl
# Restrictive security group
resource "aws_security_group" "web_server" {
  name        = "web-server-sg"
  description = "Security group for web servers"
  vpc_id      = aws_vpc.main.id
  
  # Use specific ingress rules instead of 0.0.0.0/0
  ingress {
    description = "HTTPS from ALB"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    security_groups = [aws_security_group.alb.id]
  }
  
  # Avoid 0.0.0.0/0 egress when possible
  egress {
    description = "HTTPS to internet"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  
  tags = {
    Name = "web-server-sg"
  }
}
```

---

## Pulumi Security Best Practices

### Secrets Management
```python
import pulumi
from pulumi import Config, Output
import pulumi_aws as aws

# Use Pulumi secrets
config = Config()
db_password = config.require_secret("dbPassword")  # Encrypted secret

# Reference secrets from secret managers
db_password_from_manager = aws.secretsmanager.get_secret_version(
    secret_id="prod/db/password"
).secret_string

# Create resources with encrypted outputs
kms_key = aws.kms.Key("app-key",
    description="Application encryption key",
    deletion_window_in_days=10,
    enable_key_rotation=True
)

# Export sensitive values as secrets
pulumi.export("databasePassword", pulumi.Output.secret(db_password))
```

### Secure Resource Configuration
```python
import pulumi_aws as aws
import pulumi_kubernetes as k8s

# Secure S3 bucket
bucket = aws.s3.Bucket("secure-bucket",
    acl="private",
    versioning=aws.s3.BucketVersioningArgs(
        enabled=True
    ),
    server_side_encryption_configuration=aws.s3.BucketServerSideEncryptionConfigurationArgs(
        rule=aws.s3.BucketServerSideEncryptionConfigurationRuleArgs(
            apply_server_side_encryption_by_default=aws.s3.BucketServerSideEncryptionConfigurationRuleApplyServerSideEncryptionByDefaultArgs(
                sse_algorithm="aws:kms",
                kms_master_key_id=kms_key.id
            ),
            bucket_key_enabled=True
        )
    ),
    public_access_block_configuration=aws.s3.BucketPublicAccessBlockConfigurationArgs(
        block_public_acls=True,
        block_public_policy=True,
        ignore_public_acls=True,
        restrict_public_buckets=True
    ),
    logging=aws.s3.BucketLoggingArgs(
        target_bucket=log_bucket.id,
        target_prefix="s3-logs/"
    ),
    tags={
        "Environment": "production",
        "Compliance": "SOC2"
    }
)

# Secure EKS cluster
eks_cluster = aws.eks.Cluster("secure-cluster",
    role_arn=cluster_role.arn,
    vpc_config=aws.eks.ClusterVpcConfigArgs(
        subnet_ids=private_subnet_ids,
        endpoint_private_access=True,
        endpoint_public_access=False,
        security_group_ids=[cluster_sg.id]
    ),
    enabled_cluster_log_types=[
        "api",
        "audit",
        "authenticator",
        "controllerManager",
        "scheduler"
    ],
    encryption_config=aws.eks.ClusterEncryptionConfigArgs(
        provider=aws.eks.ClusterEncryptionConfigProviderArgs(
            key_arn=kms_key.arn
        ),
        resources=["secrets"]
    ),
    tags={
        "Environment": "production"
    }
)
```

### Policy as Code with Python
```python
def validate_security_group_rules(args):
    """Validate security group doesn't allow unrestricted access"""
    for rule in args.get("ingress", []):
        cidr_blocks = rule.get("cidr_blocks", [])
        if "0.0.0.0/0" in cidr_blocks and rule.get("from_port") != 443:
            raise Exception(f"Security group allows unrestricted access on port {rule.get('from_port')}")
    return True

# Apply validation
pulumi.runtime.register_stack_transformation(validate_security_group_rules)
```

---

## Ansible Security Best Practices

### Ansible Vault for Secrets
```yaml
# Encrypt sensitive variables
# Command: ansible-vault encrypt vars/secrets.yml

---
# vars/secrets.yml (encrypted)
db_password: "{{ vault_db_password }}"
api_key: "{{ vault_api_key }}"
ssl_private_key: "{{ vault_ssl_private_key }}"
```

### Secure Playbook Structure
```yaml
---
- name: Deploy secure web application
  hosts: web_servers
  become: yes
  vars_files:
    - vars/common.yml
    - vars/secrets.yml  # Encrypted with ansible-vault
  
  tasks:
    - name: Ensure system is updated
      apt:
        update_cache: yes
        upgrade: dist
      when: ansible_os_family == "Debian"
      tags: security
    
    - name: Install security updates only
      yum:
        name: '*'
        security: yes
        state: latest
      when: ansible_os_family == "RedHat"
      tags: security
    
    - name: Configure firewall rules
      ufw:
        rule: "{{ item.rule }}"
        port: "{{ item.port }}"
        proto: "{{ item.proto }}"
        from_ip: "{{ item.from_ip }}"
      loop:
        - { rule: 'allow', port: '443', proto: 'tcp', from_ip: '10.0.0.0/8' }
        - { rule: 'allow', port: '22', proto: 'tcp', from_ip: '10.0.0.0/8' }
        - { rule: 'deny', port: 'any', proto: 'any', from_ip: '0.0.0.0/0' }
      tags: firewall
    
    - name: Set secure file permissions
      file:
        path: "{{ item.path }}"
        mode: "{{ item.mode }}"
        owner: "{{ item.owner }}"
        group: "{{ item.group }}"
      loop:
        - { path: '/etc/ssl/private', mode: '0700', owner: 'root', group: 'root' }
        - { path: '/var/log', mode: '0755', owner: 'root', group: 'root' }
      no_log: true  # Don't log sensitive operations
      tags: permissions
    
    - name: Deploy SSL certificate
      copy:
        content: "{{ ssl_certificate }}"
        dest: /etc/ssl/certs/app.crt
        mode: '0644'
        owner: root
        group: root
      notify: reload nginx
      no_log: true
    
    - name: Deploy SSL private key
      copy:
        content: "{{ ssl_private_key }}"
        dest: /etc/ssl/private/app.key
        mode: '0600'
        owner: root
        group: root
      notify: reload nginx
      no_log: true
    
    - name: Configure secure SSH
      lineinfile:
        path: /etc/ssh/sshd_config
        regexp: "{{ item.regexp }}"
        line: "{{ item.line }}"
        state: present
      loop:
        - { regexp: '^PermitRootLogin', line: 'PermitRootLogin no' }
        - { regexp: '^PasswordAuthentication', line: 'PasswordAuthentication no' }
        - { regexp: '^PubkeyAuthentication', line: 'PubkeyAuthentication yes' }
        - { regexp: '^Protocol', line: 'Protocol 2' }
      notify: restart sshd
      tags: ssh
    
    - name: Install and configure fail2ban
      package:
        name: fail2ban
        state: present
      tags: security
    
    - name: Enable audit logging
      service:
        name: auditd
        state: started
        enabled: yes
      tags: monitoring
  
  handlers:
    - name: reload nginx
      service:
        name: nginx
        state: reloaded
    
    - name: restart sshd
      service:
        name: sshd
        state: restarted
```

### Secure Roles Structure
```yaml
# roles/secure_app/tasks/main.yml
---
- name: Include OS-specific variables
  include_vars: "{{ ansible_os_family }}.yml"

- name: Validate input parameters
  assert:
    that:
      - app_environment in ['dev', 'staging', 'prod']
      - app_port | int > 1024
      - app_port | int < 65535
    fail_msg: "Invalid configuration parameters"

- name: Check for required secrets
  assert:
    that:
      - db_password is defined
      - db_password | length > 12
    fail_msg: "Database password must be defined and at least 12 characters"

- name: Create application user with limited privileges
  user:
    name: "{{ app_user }}"
    shell: /bin/false
    home: "{{ app_home }}"
    create_home: yes
    system: yes

- include_tasks: security_hardening.yml
- include_tasks: monitoring.yml
```

---

## AWS CDK Security Best Practices

### TypeScript CDK Example
```typescript
import * as cdk from 'aws-cdk-lib';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * as ec2 from 'aws-cdk-lib/aws-ec2';
import * as rds from 'aws-cdk-lib/aws-rds';
import * as kms from 'aws-cdk-lib/aws-kms';
import * as iam from 'aws-cdk-lib/aws-iam';
import { Construct } from 'constructs';

export class SecureInfrastructureStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props?: cdk.StackProps) {
    super(scope, id, props);

    // KMS key for encryption
    const encryptionKey = new kms.Key(this, 'EncryptionKey', {
      enableKeyRotation: true,
      description: 'Application encryption key',
      removalPolicy: cdk.RemovalPolicy.RETAIN,
      alias: 'alias/app-key',
    });

    // Secure S3 bucket
    const secureBucket = new s3.Bucket(this, 'SecureBucket', {
      encryption: s3.BucketEncryption.KMS,
      encryptionKey: encryptionKey,
      versioned: true,
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      enforceSSL: true,
      serverAccessLogsPrefix: 'access-logs/',
      lifecycleRules: [{
        enabled: true,
        expiration: cdk.Duration.days(90),
        transitions: [{
          storageClass: s3.StorageClass.GLACIER,
          transitionAfter: cdk.Duration.days(30),
        }],
      }],
      removalPolicy: cdk.RemovalPolicy.RETAIN,
    });

    // VPC with security best practices
    const vpc = new ec2.Vpc(this, 'SecureVPC', {
      maxAzs: 3,
      natGateways: 3,
      enableDnsHostnames: true,
      enableDnsSupport: true,
      subnetConfiguration: [
        {
          name: 'Public',
          subnetType: ec2.SubnetType.PUBLIC,
          cidrMask: 24,
        },
        {
          name: 'Private',
          subnetType: ec2.SubnetType.PRIVATE_WITH_EGRESS,
          cidrMask: 24,
        },
        {
          name: 'Isolated',
          subnetType: ec2.SubnetType.PRIVATE_ISOLATED,
          cidrMask: 24,
        },
      ],
      flowLogs: {
        'vpc-flow-logs': {
          destination: ec2.FlowLogDestination.toCloudWatchLogs(),
          trafficType: ec2.FlowLogTrafficType.ALL,
        },
      },
    });

    // Secure RDS instance
    const dbInstance = new rds.DatabaseInstance(this, 'SecureDatabase', {
      engine: rds.DatabaseInstanceEngine.postgres({
        version: rds.PostgresEngineVersion.VER_15_3,
      }),
      vpc: vpc,
      vpcSubnets: {
        subnetType: ec2.SubnetType.PRIVATE_ISOLATED,
      },
      storageEncrypted: true,
      storageEncryptionKey: encryptionKey,
      backupRetention: cdk.Duration.days(30),
      deletionProtection: true,
      cloudwatchLogsExports: ['postgresql', 'upgrade'],
      monitoringInterval: cdk.Duration.seconds(60),
      enablePerformanceInsights: true,
      performanceInsightEncryptionKey: encryptionKey,
      performanceInsightRetention: rds.PerformanceInsightRetention.LONG_TERM,
      iamAuthentication: true,
      removalPolicy: cdk.RemovalPolicy.SNAPSHOT,
    });

    // Restrictive security group
    const appSecurityGroup = new ec2.SecurityGroup(this, 'AppSecurityGroup', {
      vpc: vpc,
      description: 'Security group for application servers',
      allowAllOutbound: false,
    });

    // Add specific egress rules
    appSecurityGroup.addEgressRule(
      ec2.Peer.anyIpv4(),
      ec2.Port.tcp(443),
      'Allow HTTPS outbound'
    );

    // IAM role with least privilege
    const appRole = new iam.Role(this, 'AppRole', {
      assumedBy: new iam.ServicePrincipal('ec2.amazonaws.com'),
      description: 'Role for application EC2 instances',
      managedPolicies: [
        iam.ManagedPolicy.fromAwsManagedPolicyName('CloudWatchAgentServerPolicy'),
      ],
    });

    // Grant specific permissions
    secureBucket.grantRead(appRole);
    encryptionKey.grantDecrypt(appRole);

    // Add resource tagging
    cdk.Tags.of(this).add('Environment', 'production');
    cdk.Tags.of(this).add('Compliance', 'PCI-DSS');
    cdk.Tags.of(this).add('CostCenter', 'engineering');
  }
}
```

### Python CDK Example
```python
from aws_cdk import (
    Stack,
    aws_ec2 as ec2,
    aws_ecs as ecs,
    aws_ecs_patterns as ecs_patterns,
    aws_kms as kms,
    aws_logs as logs,
    Duration,
    RemovalPolicy,
    Tags,
)
from constructs import Construct

class SecureEcsStack(Stack):
    def __init__(self, scope: Construct, id: str, **kwargs) -> None:
        super().__init__(scope, id, **kwargs)

        # Encryption key
        encryption_key = kms.Key(
            self, "EncryptionKey",
            enable_key_rotation=True,
            description="ECS encryption key",
            removal_policy=RemovalPolicy.RETAIN,
        )

        # VPC
        vpc = ec2.Vpc(
            self, "SecureVPC",
            max_azs=3,
            nat_gateways=3,
            flow_logs={
                "default": ec2.FlowLogOptions(
                    traffic_type=ec2.FlowLogTrafficType.ALL
                )
            }
        )

        # ECS Cluster with encryption
        cluster = ecs.Cluster(
            self, "SecureCluster",
            vpc=vpc,
            container_insights=True,
        )

        # Fargate service with security best practices
        fargate_service = ecs_patterns.ApplicationLoadBalancedFargateService(
            self, "SecureService",
            cluster=cluster,
            cpu=512,
            memory_limit_mib=1024,
            desired_count=3,
            task_image_options=ecs_patterns.ApplicationLoadBalancedTaskImageOptions(
                image=ecs.ContainerImage.from_registry("amazon/amazon-ecs-sample"),
                container_port=80,
                log_driver=ecs.LogDrivers.aws_logs(
                    stream_prefix="app",
                    log_retention=logs.RetentionDays.THREE_MONTHS,
                ),
                secrets={
                    # Use secrets manager for sensitive data
                },
                environment={
                    "ENVIRONMENT": "production",
                },
            ),
            public_load_balancer=True,
            redirect_http_to_https=True,
        )

        # Configure task security
        fargate_service.task_definition.add_to_task_role_policy(
            # Add least privilege permissions
        )

        # Configure network security
        fargate_service.service.connections.security_groups[0].add_ingress_rule(
            peer=ec2.Peer.ipv4("10.0.0.0/8"),
            connection=ec2.Port.tcp(443),
            description="Allow HTTPS from internal network"
        )

        # Add tags
        Tags.of(self).add("Environment", "production")
        Tags.of(self).add("Service", "web-app")
```

---

## Docker Security Best Practices

### Secure Dockerfile
```dockerfile
# Use specific version tags, not 'latest'
FROM python:3.11.6-slim-bookworm AS base

# Set labels for metadata
LABEL maintainer="security@company.com"
LABEL version="1.0"
LABEL description="Secure Python application"

# Create non-root user
RUN groupadd -r appuser && useradd -r -g appuser appuser

# Set working directory
WORKDIR /app

# Install security updates
RUN apt-get update && \
    apt-get upgrade -y && \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

# Copy dependency files
COPY --chown=appuser:appuser requirements.txt .

# Install dependencies as root, then switch to non-root user
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY --chown=appuser:appuser . .

# Remove write permissions from app files
RUN chmod -R 555 /app && \
    chmod -R 777 /app/tmp

# Switch to non-root user
USER appuser

# Use non-privileged port
EXPOSE 8080

# Add health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import requests; requests.get('http://localhost:8080/health', timeout=2)"

# Use exec form for CMD to handle signals properly
CMD ["python", "-u", "app.py"]
```

### Multi-stage Build for Security
```dockerfile
# Build stage
FROM node:20-alpine AS builder

WORKDIR /build

# Copy package files
COPY package*.json ./

# Install ALL dependencies (including dev)
RUN npm ci

# Copy source code
COPY . .

# Build application
RUN npm run build && \
    npm prune --production

# Production stage
FROM node:20-alpine AS production

# Install dumb-init for proper signal handling
RUN apk add --no-cache dumb-init

# Create non-root user
RUN addgroup -g 1001 -S nodejs && \
    adduser -S nodejs -u 1001

WORKDIR /app

# Copy only necessary files from builder
COPY --from=builder --chown=nodejs:nodejs /build/node_modules ./node_modules
COPY --from=builder --chown=nodejs:nodejs /build/dist ./dist
COPY --from=builder --chown=nodejs:nodejs /build/package*.json ./

# Set environment to production
ENV NODE_ENV=production

# Switch to non-root user
USER nodejs

EXPOSE 3000

# Use dumb-init to handle signals
ENTRYPOINT ["dumb-init", "--"]
CMD ["node", "dist/index.js"]
```

### Docker Compose Security
```yaml
version: '3.9'

services:
  web:
    image: myapp:1.0.0
    container_name: web_app
    
    # Security options
    security_opt:
      - no-new-privileges:true
      - seccomp:unconfined  # Or use custom seccomp profile
    
    # Read-only root filesystem
    read_only: true
    tmpfs:
      - /tmp
      - /var/run
    
    # Resource limits
    deploy:
      resources:
        limits:
          cpus: '1.0'
          memory: 512M
        reservations:
          cpus: '0.5'
          memory: 256M
    
    # User specification
    user: "1001:1001"
    
    # Network configuration
    networks:
      - app_network
    
    # Environment variables from secrets
    environment:
      - DATABASE_URL_FILE=/run/secrets/db_url
    
    secrets:
      - db_url
      - api_key
    
    # Logging configuration
    logging:
      driver: "json-file"
      options:
        max-size: "10m"
        max-file: "3"
    
    # Health check
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8080/health"]
      interval: 30s
      timeout: 10s
      retries: 3
      start_period: 40s
  
  db:
    image: postgres:15.3-alpine
    container_name: postgres_db
    
    security_opt:
      - no-new-privileges:true
    
    # Isolated network
    networks:
      - db_network
    
    # Environment from secrets
    environment:
      - POSTGRES_PASSWORD_FILE=/run/secrets/db_password
    
    secrets:
      - db_password
    
    # Persistent volume
    volumes:
      - db_data:/var/lib/postgresql/data:rw
      - /etc/localtime:/etc/localtime:ro
    
    # Resource limits
    deploy:
      resources:
        limits:
          cpus: '2.0'
          memory: 2G

networks:
  app_network:
    driver: bridge
    internal: false
  db_network:
    driver: bridge
    internal: true  # No external access

volumes:
  db_data:
    driver: local
    driver_opts:
      type: none
      device: /data/postgres
      o: bind

secrets:
  db_url:
    file: ./secrets/db_url.txt
  api_key:
    file: ./secrets/api_key.txt
  db_password:
    file: ./secrets/db_password.txt
```

---

## Kubernetes Security Best Practices

### Secure Pod Definition
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: secure-app
  namespace: production
  labels:
    app: secure-app
    version: v1.0.0
  annotations:
    seccomp.security.alpha.kubernetes.io/pod: runtime/default
spec:
  # Security context at pod level
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 3000
    fsGroup: 2000
    seccompProfile:
      type: RuntimeDefault
  
  # Service account with limited permissions
  serviceAccountName: app-service-account
  automountServiceAccountToken: false
  
  containers:
  - name: app
    image: myapp:1.0.0
    imagePullPolicy: Always
    
    # Security context at container level
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      runAsNonRoot: true
      runAsUser: 1000
      capabilities:
        drop:
          - ALL
        add:
          - NET_BIND_SERVICE
    
    # Resource limits
    resources:
      requests:
        memory: "256Mi"
        cpu: "250m"
      limits:
        memory: "512Mi"
        cpu: "500m"
    
    # Environment variables from secrets
    env:
    - name: DATABASE_PASSWORD
      valueFrom:
        secretKeyRef:
          name: db-credentials
          key: password
    - name: API_KEY
      valueFrom:
        secretKeyRef:
          name: api-credentials
          key: api-key
    
    # Volume mounts
    volumeMounts:
    - name: tmp
      mountPath: /tmp
    - name: cache
      mountPath: /app/cache
    - name: config
      mountPath: /app/config
      readOnly: true
    
    # Probes
    livenessProbe:
      httpGet:
        path: /health
        port: 8080
        scheme: HTTP
      initialDelaySeconds: 30
      periodSeconds: 10
      timeoutSeconds: 5
      failureThreshold: 3
    
    readinessProbe:
      httpGet:
        path: /ready
        port: 8080
        scheme: HTTP
      initialDelaySeconds: 10
      periodSeconds: 5
      timeoutSeconds: 3
      failureThreshold: 3
  
  volumes:
  - name: tmp
    emptyDir: {}
  - name: cache
    emptyDir: {}
  - name: config
    configMap:
      name: app-config
      defaultMode: 0444
  
  # Node affinity for specific node pools
  affinity:
    nodeAffinity:
      requiredDuringSchedulingIgnoredDuringExecution:
        nodeSelectorTerms:
        - matchExpressions:
          - key: node.kubernetes.io/purpose
            operator: In
            values:
            - application
```

### Network Policy
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: app-network-policy
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: secure-app
  
  policyTypes:
  - Ingress
  - Egress
  
  # Ingress rules
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          name: ingress-nginx
    - podSelector:
        matchLabels:
          app: frontend
    ports:
    - protocol: TCP
      port: 8080
  
  # Egress rules
  egress:
  # Allow DNS
  - to:
    - namespaceSelector:
        matchLabels:
          name: kube-system
      podSelector:
        matchLabels:
          k8s-app: kube-dns
    ports:
    - protocol: UDP
      port: 53
  
  # Allow database access
  - to:
    - podSelector:
        matchLabels:
          app: database
    ports:
    - protocol: TCP
      port: 5432
  
  # Allow external HTTPS
  - to:
    - namespaceSelector: {}
    ports:
    - protocol: TCP
      port: 443
```

### Pod Security Policy / Pod Security Standards
```yaml
apiVersion: policy/v1beta1
kind: PodSecurityPolicy
metadata:
  name: restricted
  annotations:
    seccomp.security.alpha.kubernetes.io/allowedProfileNames: 'runtime/default'
    apparmor.security.beta.kubernetes.io/allowedProfileNames: 'runtime/default'
    seccomp.security.alpha.kubernetes.io/defaultProfileName: 'runtime/default'
    apparmor.security.beta.kubernetes.io/defaultProfileName: 'runtime/default'
spec:
  privileged: false
  allowPrivilegeEscalation: false
  
  # Required to prevent escalations to root
  requiredDropCapabilities:
    - ALL
  
  # Allow core volume types
  volumes:
    - 'configMap'
    - 'emptyDir'
    - 'projected'
    - 'secret'
    - 'downwardAPI'
    - 'persistentVolumeClaim'
  
  hostNetwork: false
  hostIPC: false
  hostPID: false
  
  runAsUser:
    rule: 'MustRunAsNonRoot'
  
  seLinux:
    rule: 'RunAsAny'
  
  supplementalGroups:
    rule: 'RunAsAny'
  
  fsGroup:
    rule: 'RunAsAny'
  
  readOnlyRootFilesystem: true
```

### Secrets Management
```yaml
apiVersion: v1
kind: Secret
metadata:
  name: db-credentials
  namespace: production
type: Opaque
data:
  # Values should be base64 encoded
  # Better: Use external secrets operator or sealed secrets
  username: YWRtaW4=
  password: c3VwZXJzZWNyZXQ=

---
# Using External Secrets Operator
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: db-credentials
  namespace: production
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: aws-secrets-manager
    kind: SecretStore
  target:
    name: db-credentials
    creationPolicy: Owner
  data:
  - secretKey: username
    remoteRef:
      key: prod/db/credentials
      property: username
  - secretKey: password
    remoteRef:
      key: prod/db/credentials
      property: password
```

### RBAC Configuration
```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: app-service-account
  namespace: production

---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: app-role
  namespace: production
rules:
- apiGroups: [""]
  resources: ["configmaps", "secrets"]
  verbs: ["get", "list"]
- apiGroups: [""]
  resources: ["pods"]
  verbs: ["get", "list"]

---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: app-role-binding
  namespace: production
subjects:
- kind: ServiceAccount
  name: app-service-account
  namespace: production
roleRef:
  kind: Role
  name: app-role
  apiGroup: rbac.authorization.k8s.io
```

---

## CI/CD Security for IaC

### Pre-commit Hooks
```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/antonbabenko/pre-commit-terraform
    rev: v1.83.5
    hooks:
      - id: terraform_fmt
      - id: terraform_validate
      - id: terraform_tflint
      - id: terraform_tfsec
      - id: terraform_checkov

  - repo: https://github.com/Yelp/detect-secrets
    rev: v1.4.0
    hooks:
      - id: detect-secrets
        args: ['--baseline', '.secrets.baseline']

  - repo: https://github.com/hadolint/hadolint
    rev: v2.12.0
    hooks:
      - id: hadolint-docker
```

### GitHub Actions Security Scanning
```yaml
name: IaC Security Scan

on:
  push:
    branches: [ main, develop ]
  pull_request:
    branches: [ main ]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    
    steps:
    - name: Checkout code
      uses: actions/checkout@v4
    
    - name: Run Trivy vulnerability scanner
      uses: aquasecurity/trivy-action@master
      with:
        scan-type: 'config'
        scan-ref: '.'
        format: 'sarif'
        output: 'trivy-results.sarif'
    
    - name: Upload Trivy results to GitHub Security
      uses: github/codeql-action/upload-sarif@v2
      with:
        sarif_file: 'trivy-results.sarif'
    
    - name: Run Checkov
      uses: bridgecrewio/checkov-action@master
      with:
        directory: .
        framework: terraform,dockerfile,kubernetes
        output_format: sarif
        output_file_path: checkov-results.sarif
    
    - name: Run tfsec
      uses: aquasecurity/tfsec-action@v1.0.0
      with:
        working_directory: terraform/
        format: sarif
        sarif_file: tfsec-results.sarif
    
    - name: Run KICS
      uses: checkmarx/kics-github-action@v1.7
      with:
        path: '.'
        output_path: kics-results.sarif
        output_formats: 'sarif'
        exclude_paths: '.git/,node_modules/'
    
    - name: Detect secrets
      uses: trufflesecurity/trufflehog@main
      with:
        path: ./
        base: ${{ github.event.repository.default_branch }}
        head: HEAD
```

### GitLab CI Security
```yaml
# .gitlab-ci.yml
stages:
  - validate
  - security-scan
  - deploy

variables:
  TF_VERSION: "1.6.0"

terraform-validate:
  stage: validate
  image: hashicorp/terraform:$TF_VERSION
  script:
    - terraform init -backend=false
    - terraform validate
    - terraform fmt -check -recursive

terraform-security:
  stage: security-scan
  image: aquasec/tfsec:latest
  script:
    - tfsec . --format json --out tfsec-report.json
  artifacts:
    reports:
      sast: tfsec-report.json
    when: always

checkov-scan:
  stage: security-scan
  image: bridgecrew/checkov:latest
  script:
    - checkov -d . --framework terraform --output sarif
  artifacts:
    reports:
      sast: results.sarif

container-scanning:
  stage: security-scan
  image: aquasec/trivy:latest
  script:
    - trivy config . --format sarif --output trivy-config.sarif
    - trivy image $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA --format sarif --output trivy-image.sarif
  artifacts:
    reports:
      sast:
        - trivy-config.sarif
        - trivy-image.sarif

secret-detection:
  stage: security-scan
  image: trufflesecurity/trufflehog:latest
  script:
    - trufflehog filesystem . --json --no-update
  allow_failure: true
```

---

## Security Scanning Tools

### Recommended Tools by Category

#### Terraform
- **TFSec** - Static analysis for Terraform
- **Checkov** - Policy-as-code framework
- **Terraform Sentinel** - Policy enforcement
- **Terrascan** - Detect compliance violations
- **Infracost** - Cost estimation with security insights

#### Docker
- **Trivy** - Comprehensive vulnerability scanner
- **Hadolint** - Dockerfile linter
- **Dockle** - Container image linter
- **Clair** - Container vulnerability scanner
- **Anchore** - Container security and compliance

#### Kubernetes
- **Kubesec** - Security risk analysis
- **Kube-bench** - CIS Kubernetes benchmark
- **Kube-hunter** - Active security testing
- **Polaris** - Best practices validation
- **Falco** - Runtime security monitoring

#### Secrets Detection
- **TruffleHog** - Secrets scanning
- **GitLeaks** - Git repository scanning
- **Detect-secrets** - Baseline secrets detection
- **AWS Secrets Scanner** - AWS-specific scanning

#### Multi-Tool
- **KICS** - Multi-platform IaC scanner
- **Snyk** - Developer-first security
- **Prisma Cloud** - Comprehensive cloud security
- **Aqua Security** - Full-stack cloud native security

---

## Compliance Frameworks

### PCI-DSS Requirements
```yaml
# Key requirements for IaC
- Requirement 1: Implement firewalls and network segmentation
- Requirement 2: Secure configurations (no defaults)
- Requirement 3: Protect stored cardholder data (encryption)
- Requirement 4: Encrypt transmission (TLS/SSL)
- Requirement 6: Secure development lifecycle
- Requirement 8: Strong access controls
- Requirement 10: Logging and monitoring
```

### HIPAA Compliance
```yaml
# Key controls in IaC
- Encryption at rest and in transit
- Access controls and authentication
- Audit logging and monitoring
- Data backup and disaster recovery
- Business associate agreements automation
```

### SOC 2 Trust Principles
```yaml
# Security, Availability, Processing Integrity, Confidentiality, Privacy
- Security: Access controls, encryption, monitoring
- Availability: High availability, disaster recovery
- Processing Integrity: Data validation, error handling
- Confidentiality: Data classification, encryption
- Privacy: Data minimization, consent management
```

### CIS Benchmarks
```yaml
# Implement CIS recommendations
- AWS CIS Foundations Benchmark
- Azure CIS Foundations Benchmark
- GCP CIS Foundations Benchmark
- Kubernetes CIS Benchmark
- Docker CIS Benchmark
```

---

## Code Review Checklist

### Security Review Items
- [ ] No hardcoded secrets or credentials
- [ ] Encryption enabled for data at rest and in transit
- [ ] Least privilege IAM policies
- [ ] Network security groups properly configured
- [ ] Logging and monitoring enabled
- [ ] Backup and disaster recovery configured
- [ ] Resource tagging for governance
- [ ] Cost controls and budget alerts
- [ ] Security scanning integrated in CI/CD
- [ ] Compliance requirements met
- [ ] Documentation updated
- [ ] State file security configured
- [ ] No public access unless required
- [ ] Secure defaults used
- [ ] Version pinning for dependencies

---

## Emergency Response Procedures

### Incident Response for IaC
```bash
# 1. Identify compromised resources
terraform state list | grep <compromised-resource>

# 2. Isolate affected resources
terraform taint <resource>
# Or modify security groups to block access

# 3. Rotate credentials immediately
aws iam create-access-key --user-name <user>
aws iam delete-access-key --user-name <user> --access-key-id <old-key>

# 4. Review CloudTrail/audit logs
aws cloudtrail lookup-events --lookup-attributes AttributeKey=ResourceName,AttributeValue=<resource>

# 5. Document incident
# Create incident report with timeline and impact

# 6. Remediate and harden
terraform apply -replace=<resource>

# 7. Post-incident review
# Update IaC code with additional security controls
```

---

## AI Code Generation Guidelines

### When Generating IaC Code:
1. **Always ask for clarification** on environment (dev/staging/prod) and compliance requirements
2. **Start with security-first** approach - add security controls from the beginning
3. **Use parameterization** - make code reusable with variables
4. **Include validation** - add input validation and constraints
5. **Add comprehensive comments** - explain security decisions
6. **Provide complete examples** - include all required security components
7. **Reference documentation** - cite relevant security standards
8. **Consider costs** - optimize for cost-effectiveness
9. **Think about operations** - include monitoring and alerting
10. **Plan for disaster recovery** - include backup and recovery mechanisms

### Code Generation Template
```
1. Understand requirements and constraints
2. Identify compliance and security requirements
3. Design architecture with security layers
4. Implement with security best practices
5. Add monitoring and logging
6. Include documentation and comments
7. Provide deployment instructions
8. Add testing and validation steps
```

---

## Additional Resources

### Documentation Links
- [Terraform Security Best Practices](https://www.terraform.io/docs/cloud/guides/recommended-practices/index.html)
- [AWS Well-Architected Framework](https://aws.amazon.com/architecture/well-architected/)
- [Azure Security Best Practices](https://docs.microsoft.com/en-us/azure/security/fundamentals/best-practices-and-patterns)
- [GCP Security Best Practices](https://cloud.google.com/security/best-practices)
- [Kubernetes Security Documentation](https://kubernetes.io/docs/concepts/security/)
- [Docker Security Best Practices](https://docs.docker.com/engine/security/)
- [OWASP IaC Security](https://owasp.org/www-project-devsecops-guideline/)

### Training and Certification
- AWS Certified Security - Specialty
- Certified Kubernetes Security Specialist (CKS)
- HashiCorp Certified: Terraform Associate
- GIAC Cloud Security Automation (GCSA)

---

## Version Control
- Document Version: 1.0
- Last Updated: November 17, 2025
- Next Review: Quarterly

---

## Contact and Support
For questions or updates to these guidelines, contact the Security Engineering team or DevSecOps team.

**Remember: Security is not an afterthought - it must be built into infrastructure from the beginning.**
