import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransport,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';

export const ALLOWED_COSE_ALGORITHMS = [-7, -8, -257] as const;

export interface VerifiedRegistration {
  credentialId: string;
  publicKeyB64: string;
  coseAlg: number;
  signCount: number;
  aaguid: string;
}

export interface VerifiedAuthentication {
  credentialId: string;
  newCounter: number;
  userVerified: boolean;
}

export interface PasskeyVerifierPort {
  createRegistrationOptions(params: {
    userId: string;
    userName: string;
    challenge: string;
    excludeCredentialIds: string[];
  }): Promise<Record<string, unknown>>;

  verifyRegistration(params: {
    response: RegistrationResponseJSON;
    expectedChallenge: string;
    expectedOrigin: string;
    expectedRpId: string;
  }): Promise<VerifiedRegistration>;

  createAuthenticationOptions(params: {
    challenge: string;
    allowCredentialIds: string[];
  }): Promise<Record<string, unknown>>;

  verifyAuthentication(params: {
    response: AuthenticationResponseJSON;
    expectedChallenge: string;
    expectedOrigin: string;
    expectedRpId: string;
    credential: {
      id: string;
      publicKey: Uint8Array<ArrayBuffer>;
      counter: number;
      transports?: AuthenticatorTransport[];
    };
  }): Promise<VerifiedAuthentication>;
}

/** Best-effort WebAuthn Signal API notifier (server table remains the authoritative source of truth). */
export interface SignalApiPort {
  notifyAcceptedCredentials(userId: string, activeCredentialIds: string[]): Promise<void>;
}

export class BestEffortSignalApiNotifier implements SignalApiPort {
  readonly notifications: Array<{ userId: string; activeCredentialIds: string[]; at: string }> = [];

  async notifyAcceptedCredentials(userId: string, activeCredentialIds: string[]): Promise<void> {
    // Best-effort local record / async client signal queue; failures never block revocation
    this.notifications.push({
      userId,
      activeCredentialIds: [...activeCredentialIds],
      at: new Date().toISOString(),
    });
  }
}

export class WebAuthnServerAdapter implements PasskeyVerifierPort {
  constructor(
    private readonly rpId: string,
    private readonly rpName: string,
  ) {}

  async createRegistrationOptions(params: {
    userId: string;
    userName: string;
    challenge: string;
    excludeCredentialIds: string[];
  }): Promise<Record<string, unknown>> {
    const opts = await generateRegistrationOptions({
      rpName: this.rpName,
      rpID: this.rpId,
      userName: params.userName,
      userID: new TextEncoder().encode(params.userId),
      challenge: params.challenge,
      supportedAlgorithmIDs: [...ALLOWED_COSE_ALGORITHMS],
      authenticatorSelection: {
        userVerification: 'required',
        residentKey: 'required',
      },
      excludeCredentials: params.excludeCredentialIds.map((id) => ({ id })),
    });
    return opts as unknown as Record<string, unknown>;
  }

  async verifyRegistration(params: {
    response: RegistrationResponseJSON;
    expectedChallenge: string;
    expectedOrigin: string;
    expectedRpId: string;
  }): Promise<VerifiedRegistration> {
    const verification = await verifyRegistrationResponse({
      response: params.response,
      expectedChallenge: params.expectedChallenge,
      expectedOrigin: params.expectedOrigin,
      expectedRPID: params.expectedRpId,
      requireUserVerification: true,
      supportedAlgorithmIDs: [...ALLOWED_COSE_ALGORITHMS],
    });

    if (!verification.verified || !verification.registrationInfo) {
      throw new Error('WebAuthn registration verification failed');
    }

    const { credential, aaguid } = verification.registrationInfo;
    return {
      credentialId: credential.id,
      publicKeyB64: Buffer.from(credential.publicKey).toString('base64'),
      coseAlg: -7,
      signCount: credential.counter,
      aaguid,
    };
  }

  async createAuthenticationOptions(params: {
    challenge: string;
    allowCredentialIds: string[];
  }): Promise<Record<string, unknown>> {
    const opts = await generateAuthenticationOptions({
      rpID: this.rpId,
      challenge: params.challenge,
      userVerification: 'required',
      allowCredentials: params.allowCredentialIds.map((id) => ({ id })),
    });
    return opts as unknown as Record<string, unknown>;
  }

  async verifyAuthentication(params: {
    response: AuthenticationResponseJSON;
    expectedChallenge: string;
    expectedOrigin: string;
    expectedRpId: string;
    credential: {
      id: string;
      publicKey: Uint8Array<ArrayBuffer>;
      counter: number;
      transports?: AuthenticatorTransport[];
    };
  }): Promise<VerifiedAuthentication> {
    const verification = await verifyAuthenticationResponse({
      response: params.response,
      expectedChallenge: params.expectedChallenge,
      expectedOrigin: params.expectedOrigin,
      expectedRPID: params.expectedRpId,
      requireUserVerification: true,
      credential: params.credential,
    });

    if (!verification.verified) {
      throw new Error('WebAuthn authentication verification failed');
    }

    const { authenticationInfo } = verification;
    if (!authenticationInfo.userVerified) {
      throw new Error('WebAuthn userVerification flag was false');
    }

    return {
      credentialId: authenticationInfo.credentialID,
      newCounter: authenticationInfo.newCounter,
      userVerified: authenticationInfo.userVerified,
    };
  }
}
