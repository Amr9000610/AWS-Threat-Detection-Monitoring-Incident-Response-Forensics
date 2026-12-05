
# ============================================================
# VPC NETWORK INFRASTRUCTURE
# ============================================================

# 1. VPC
resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name        = "${var.project_name}-vpc"
    Environment = var.environment
    Purpose     = "threat-detection-network"
  }
}

# 2. Public Subnets
resource "aws_subnet" "public" {
  count = length(var.public_subnet_cidrs)

  vpc_id                  = aws_vpc.main.id
  cidr_block              = var.public_subnet_cidrs[count.index]
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = true

  tags = {
    Name        = "${var.project_name}-public-${count.index + 1}"
    Environment = var.environment
    Type        = "Public"
  }
}

# 3. Private Subnets
resource "aws_subnet" "private" {
  count = length(var.private_subnet_cidrs)

  vpc_id            = aws_vpc.main.id
  cidr_block        = var.private_subnet_cidrs[count.index]
  availability_zone = var.availability_zones[count.index]

  tags = {
    Name        = "${var.project_name}-private-${count.index + 1}"
    Environment = var.environment
    Type        = "Private"
  }
}
# 3.5 Dedicated Incident Response Quarantine Subnet
resource "aws_subnet" "quarantine" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = var.quarantine_subnet_cidr
  availability_zone       = var.availability_zones[0]
  map_public_ip_on_launch = false

  tags = {
    Name        = "${var.project_name}-quarantine-subnet"
    Environment = var.environment
    Type        = "Quarantine"
    Purpose     = "incident-response-isolation"
  }
}

# Dedicated route table with no Internet or NAT route
resource "aws_route_table" "quarantine" {
  vpc_id = aws_vpc.main.id

  tags = {
    Name        = "${var.project_name}-quarantine-rt"
    Environment = var.environment
    Purpose     = "isolated-quarantine-network"
  }
}

resource "aws_route_table_association" "quarantine" {
  subnet_id      = aws_subnet.quarantine.id
  route_table_id = aws_route_table.quarantine.id
}
# 4. Internet Gateway
resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id

  tags = {
    Name = "${var.project_name}-igw"
  }
}

# 5. Elastic IP for NAT Gateway
resource "aws_eip" "nat" {
  count  = var.enable_nat_gateway ? 1 : 0
  domain = "vpc"

  tags = {
    Name = "${var.project_name}-nat-eip"
  }
}

# 6. NAT Gateway
resource "aws_nat_gateway" "main" {
  count             = var.enable_nat_gateway ? 1 : 0
  allocation_id     = aws_eip.nat[0].id
  subnet_id         = aws_subnet.public[0].id
  connectivity_type = "public"

  tags = {
    Name = "${var.project_name}-nat-gateway"
  }

  depends_on = [
    aws_internet_gateway.main,
    aws_route_table_association.public
  ]
}

# 7. Public Route Table
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }

  tags = {
    Name = "${var.project_name}-public-rt"
  }
}

# 8. Public Route Table Associations
resource "aws_route_table_association" "public" {
  count = length(aws_subnet.public)

  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

# 9. Private Route Table
resource "aws_route_table" "private" {
  vpc_id = aws_vpc.main.id

  tags = {
    Name = "${var.project_name}-private-rt"
  }
}

# 10. Private Route Table Associations
resource "aws_route_table_association" "private" {
  count = length(aws_subnet.private)

  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

# 11. Private Route through NAT Gateway
resource "aws_route" "private_nat" {
  count                  = var.enable_nat_gateway ? 1 : 0
  route_table_id         = aws_route_table.private.id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.main[0].id
}

# Close the automatically created default security group; workloads must use explicit SGs.
resource "aws_default_security_group" "main" {
  vpc_id  = aws_vpc.main.id
  ingress = []
  egress  = []

  tags = {
    Name        = "${var.project_name}-default-sg-closed"
    Environment = var.environment
    Purpose     = "default-security-group-hardening"
  }
}

# 12. Application Security Group
resource "aws_security_group" "application" {
  name        = "${var.project_name}-application-sg"
  description = "Security group for application resources"
  vpc_id      = aws_vpc.main.id

  egress {
    description = "Allow outbound HTTPS"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name        = "${var.project_name}-application-sg"
    Environment = var.environment
  }
}

# ============================================================
# OUTPUTS
# ============================================================

output "vpc_id" {
  description = "ID of the created VPC"
  value       = aws_vpc.main.id
}

output "public_subnet_ids" {
  description = "IDs of public subnets"
  value       = aws_subnet.public[*].id
}

output "private_subnet_ids" {
  description = "IDs of private subnets"
  value       = aws_subnet.private[*].id
}

output "application_security_group_id" {
  description = "Application Security Group ID"
  value       = aws_security_group.application.id
}

output "nat_gateway_id" {
  description = "ID of the NAT Gateway"
  value       = try(aws_nat_gateway.main[0].id, null)
}
output "quarantine_subnet_id" {
  description = "Dedicated isolated subnet for incident response quarantine."
  value       = aws_subnet.quarantine.id
}