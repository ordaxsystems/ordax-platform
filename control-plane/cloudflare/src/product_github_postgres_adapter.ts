import {
  applyGithubAuthorityRevocation,
  beginOwnerGithubAuthorizationCompletion,
  completeOwnerGithubAuthorization,
  createOwnerGithubAuthorizationChallenge,
  readOwnerGithubRepositoryCandidates,
  selectOwnerGithubRepository,
} from "./product_postgres_store.ts";
import type {ProductGithubAuthorizationDependencies} from "./product_owner_github_authorization.ts";
import type {ProductGithubWebhookDependencies} from "./product_github_webhook.ts";

/** Canonical production persistence adapter. OAuth and webhook verification
 * stay in the shared handlers; only this adapter owns PostgreSQL RPC calls. */
export const productGithubAuthorizationPostgresDependencies:ProductGithubAuthorizationDependencies={
  createChallenge:createOwnerGithubAuthorizationChallenge,
  beginCompletion:beginOwnerGithubAuthorizationCompletion,
  completeAuthorization:completeOwnerGithubAuthorization,
  readCandidates:readOwnerGithubRepositoryCandidates,
  selectRepository:selectOwnerGithubRepository,
};
export const productGithubWebhookPostgresDependencies:ProductGithubWebhookDependencies={
  applyRevocation:applyGithubAuthorityRevocation,
};
