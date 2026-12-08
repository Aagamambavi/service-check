# Service Check

Service Check is a cloud-hosted website and API monitoring app built for NJIT IT 342 (Cloud Services). It checks whether an endpoint responds as expected, records its status and response time, and tracks when an incident opens and when the endpoint recovers.

[Open the Service Check demo](https://dohjkp7kpab4i.cloudfront.net/). The AWS environment may be paused between demos to control costs.

## What the app does

- Lets users register, verify their email, and sign in through Amazon Cognito with required authenticator-app MFA.
- Lets signed-in users add, search, edit, and delete their own monitored services.
- Runs on-demand and scheduled checks against approved endpoints. Each result records the expected and actual HTTP status, response time, timestamp, and outcome.
- Stores check history and incidents in PostgreSQL. Three consecutive failed checks open an automatic incident. A later passing check records recovery.
- Lets service owners create, view, edit, and delete manual incident reports from check history.
- Offers sysadmin tips with text search, category filtering, and sorting by title or category through `GET /api/tips`.
- Provides a signed-in JSON search endpoint at `GET /api/services?query=Health%20Demo` and a health endpoint at `GET /health`.

## AWS architecture

![Final Milestone 3 AWS deployment diagram](docs/service-check-architecture.png)

The app runs in Ohio (`us-east-2)). CloudFront serves the public site over HTTPS and forwards requests to an Application Load Balancer. The load balancer checks `/health` and routes traffic to two private EC2 servers running Flask and Gunicorn, one in each Availability Zone. Both servers use the same private Multi-AZ RDS PostgreSQL database.

Security groups allow the load balancer to reach the app on port 8000 and the app to reach PostgreSQL on port 5432. The regional NAT gateway provides outbound access from the private app subnets. The database and Cognito configuration are supplied through server-side environment files. CloudWatch collects application logs from the primary server. An IAM role grants AWS permissions to the app server. The private S3 bucket is used for project storage.

## Deployment and recovery

- Deploy changes from `main` through AWS Systems Manager Session Manager, one EC2 server at a time. Record the current commit, update the checkout and dependencies, restart `service-check`, and confirm the target is healthy before updating the second server. If an update fails, return to the recorded commit and restart the service.
- Both EC2 servers handle web requests. The systemd timer runs on the primary server only. The second server can take over scheduled checks manually.
- During the recovery test, the second server served web traffic while the first was out of rotation. A manual scheduler run on the second server saved new database results. RDS Multi-AZ was configured, and the exercise tested application-tier recovery.
- AWS Budgets sends spending alerts. During a longer pause, preserve the database, app storage, and configuration needed to restore the deployment. After restoring the environment, verify both targets, HTTPS sign-in, and new scheduled results.

## Demo walkthrough

1. Sign in with a verified demo account, enter the authenticator code, and open **Services**.
2. Search for a saved service and click **Check now** on an approved demo endpoint. Show the actual HTTP status and response time.
3. Open the service history and show a failed check, its incident, and a later recovery. Point out a result recorded by the scheduler.
4. Create a manual incident report, edit its status, then delete the demo report.
5. In **Tips**, search for `backup`, filter to **Recovery**, and show **Test your backups**. Show the JSON at `/api/tips?query=backup&category=Recovery&sort=title`.
6. Open CloudWatch logs and the load balancer target health view.

## AI assistance

I used AI to help write parts of the application code. When I ran into errors I couldn’t resolve on my own, I sometimes used it to help figure out what was wrong. I reviewed the code and tested the changes myself.
