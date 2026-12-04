# Jupyter Service

Jupyter Lab environment for exploring Nemesis data through Hasura GraphQL.

## Features

- JupyterLab with Python data science packages
- Pre-configured Hasura GraphQL client
- Sample notebooks demonstrating data exploration
- Direct access to Nemesis PostgreSQL database

## Access

Available at: `/jupyter/` when Nemesis is running

## Environment Variables

- `HASURA_GRAPHQL_URL`: Hasura GraphQL endpoint URL. Notebooks query as a Nemesis user: each asks for an API
  token (create one in the web UI under Settings > API tokens, not limited to projects) and sends it with every
  request, so a notebook sees what that user's role and projects allow. Notebooks never get the admin secret, so
  they cannot run SQL or change metadata.
- `NEMESIS_API_TOKEN` (optional): used in place of the prompt when set in the notebook's environment.