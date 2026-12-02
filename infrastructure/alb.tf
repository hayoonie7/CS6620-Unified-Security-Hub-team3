# Second public subnet for multi-AZ ALB
resource "aws_subnet" "public_2" {
  vpc_id                  = aws_vpc.security_hub.id
  cidr_block              = "10.0.3.0/24"
  availability_zone       = "us-east-1b"
  map_public_ip_on_launch = false

  tags = {
    Name = "security-hub-public-subnet-2"
  }
}

resource "aws_route_table_association" "public_2" {
  subnet_id      = aws_subnet.public_2.id
  route_table_id = aws_route_table.public.id
}

# Application Load Balancer security group
resource "aws_security_group" "alb" {
  name        = "security-hub-alb-sg"
  description = "Application load balancer sg"
  vpc_id      = aws_vpc.security_hub.id

  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

}

# Application Load Balancer
resource "aws_lb" "api" {
  name               = "security-hub-alb"
  internal           = false
  load_balancer_type = "application"
  ip_address_type    = "ipv4"

  security_groups = [aws_security_group.alb.id]

  subnets = [
    aws_subnet.public.id,
    aws_subnet.public_2.id
  ]
}

# API target group
resource "aws_lb_target_group" "api" {
  name             = "security-hub-api-tg"
  port             = 80
  protocol         = "HTTP"
  protocol_version = "HTTP1"
  target_type      = "instance"
  vpc_id           = aws_vpc.security_hub.id

  health_check {
    enabled             = true
    path                = "/docs"
    protocol            = "HTTP"
    port                = "traffic-port"
    interval            = 30
    timeout             = 5
    healthy_threshold   = 5
    unhealthy_threshold = 2
    matcher             = "200"
  }
}

# HTTP listener
resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.api.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.api.arn

    forward {
      target_group {
        arn    = aws_lb_target_group.api.arn
        weight = 1
      }

      stickiness {
        enabled  = false
        duration = 3600
      }
    }
  }
}

output "alb_dns_name" {
  value = aws_lb.api.dns_name
}

output "public_subnet_2_id" {
  value = aws_subnet.public_2.id
}

output "api_target_group_arn" {
  value = aws_lb_target_group.api.arn
}

resource "aws_security_group_rule" "alb_to_api" {
  type                     = "egress"
  from_port                = 8080
  to_port                  = 8080
  protocol                 = "tcp"
  security_group_id        = aws_security_group.alb.id
  source_security_group_id = aws_security_group.api.id
}
