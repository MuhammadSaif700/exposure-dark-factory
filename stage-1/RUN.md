# Run Exposure Stage 1

From the repository root, build the image and start a container with the API on port 8080.

```sh
docker build -t exposure-stage-1 stage-1
docker run -d --name exposure-stage-1 -e PORT=8080 -p 8080:8080 exposure-stage-1
```

Check readiness at `GET http://localhost:8080/health`. Initialize teams, deployments,
and tokens with `POST /_test/reset` before using the authenticated endpoints.

`docker restart exposure-stage-1` retains the database. To retain data when replacing
the container as well, add `-v exposure-stage-1-data:/app/data` to the run command.
The image requires no outbound network access at runtime.

The planner picks one released target per eligible deployment and package by maximizing
the total current weight it can close. It ranks those upgrades by the weight closed.
It breaks target ties by oldest version and upgrade ties by deployment ID and package.
