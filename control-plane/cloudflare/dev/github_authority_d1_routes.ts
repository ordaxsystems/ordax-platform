import {
  createOwnerGithubAuthorizationHandler,
  PRODUCT_OWNER_GITHUB_AUTHORIZATION_CHALLENGES_PATH,
  PRODUCT_OWNER_GITHUB_AUTHORIZATION_COMPLETIONS_PATH,
  PRODUCT_OWNER_GITHUB_REPOSITORY_CANDIDATES_PATH,
  PRODUCT_OWNER_GITHUB_REPOSITORY_SELECTIONS_PATH,
  type ProductGithubAppEnv,
} from "../src/product_owner_github_authorization.ts";
import {
  createProductGithubWebhookHandler,
  PRODUCT_GITHUB_WEBHOOK_PATH,
  type ProductGithubWebhookEnv,
} from "../src/product_github_webhook.ts";
import {
  applyGithubAuthorityRevocationD1,
  beginOwnerGithubAuthorizationCompletionD1,
  completeOwnerGithubAuthorizationD1,
  createOwnerGithubAuthorizationChallengeD1,
  readOwnerGithubRepositoryCandidatesD1,
  selectOwnerGithubRepositoryD1,
  type GithubD1Env,
} from "./github_authority_d1_store.ts";
import type { ProductAuthEnv } from "../src/product_auth.ts";

export type GithubD1WorkerEnv = GithubD1Env & ProductAuthEnv & ProductGithubAppEnv & ProductGithubWebhookEnv;

export {
  PRODUCT_OWNER_GITHUB_AUTHORIZATION_CHALLENGES_PATH,
  PRODUCT_OWNER_GITHUB_AUTHORIZATION_COMPLETIONS_PATH,
  PRODUCT_OWNER_GITHUB_REPOSITORY_CANDIDATES_PATH,
  PRODUCT_OWNER_GITHUB_REPOSITORY_SELECTIONS_PATH,
  PRODUCT_GITHUB_WEBHOOK_PATH,
};

/** Reuse the canonical server-side PKCE/OAuth/GitHub API verifier and only
 * replace its persistence boundary. No provider identity enters from HTTP. */
export function handleOwnerGithubAuthorizationD1(request:Request,env:GithubD1WorkerEnv):Promise<Response>{
  const handler=createOwnerGithubAuthorizationHandler(env as never,{
    createChallenge:async(_postgres,input)=>createOwnerGithubAuthorizationChallengeD1(env,input),
    beginCompletion:async(_postgres,input)=>beginOwnerGithubAuthorizationCompletionD1(env,input),
    completeAuthorization:async(_postgres,input)=>completeOwnerGithubAuthorizationD1(env,input),
    readCandidates:async(_postgres,input)=>readOwnerGithubRepositoryCandidatesD1(env,input),
    selectRepository:async(_postgres,input)=>selectOwnerGithubRepositoryD1(env,input),
  });
  return handler(request);
}

/** Reuse the canonical raw-body HMAC validator and normalized signed-event
 * parser. D1 receives only the normalized provider authority from that handler. */
export function handleProductGithubWebhookD1(request:Request,env:GithubD1WorkerEnv):Promise<Response>{
  const handler=createProductGithubWebhookHandler(env as never,{
    applyRevocation:async(_postgres,input)=>applyGithubAuthorityRevocationD1(env,input),
  });
  return handler(request);
}
