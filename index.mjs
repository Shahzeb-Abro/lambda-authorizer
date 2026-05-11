// index.mjs
import jwt from "jsonwebtoken";
import {
  SecretsManagerClient,
  GetSecretValueCommand,
} from "@aws-sdk/client-secrets-manager";

const client = new SecretsManagerClient({ region: "ap-south-1" });
let cachedSecret = null;

async function getSigningKey() {
  if (cachedSecret) return cachedSecret;

  const command = new GetSecretValueCommand({
    SecretId: process.env.SECRET_NAME,
  });
  const response = await client.send(command);
  cachedSecret = JSON.parse(response.SecretString).signingKey;
  return cachedSecret;
}

export const handler = async (event) => {
  const authHeader = event.authorizationToken;

  // Reject if no Authorization header or missing Bearer prefix
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    throw new Error("Unauthorized");
  }

  const token = authHeader.slice(7); // strip "Bearer " prefix

  try {
    const signingKey = await getSigningKey();

    // Verifies signature + expiry + audience in one call
    const decoded = jwt.verify(token, signingKey, {
      algorithms: ["HS256"],
      audience: "restservice", // matches your aud claim
    });

    return generatePolicy("user", "Allow", event.methodArn, {
      username: decoded.user_name || "",
      clientId: decoded.client_id || "",
      jti: decoded.jti || "",
    });
  } catch (err) {
    throw new Error("Unauthorized");
  }
};

function generatePolicy(principalId, effect, resource, context = {}) {
  return {
    principalId,
    policyDocument: {
      Version: "2012-10-17",
      Statement: [
        {
          Action: "execute-api:Invoke",
          Effect: effect,
          Resource: resource,
        },
      ],
    },
    context,
  };
}
