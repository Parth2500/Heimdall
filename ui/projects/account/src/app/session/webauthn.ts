import { Injectable } from '@angular/core';

/**
 * The browser side of WebAuthn. It uses the JSON forms of the browser itself, so the page converts
 * no bytes. A class, so tests can replace it.
 */
@Injectable({ providedIn: 'root' })
export class WebAuthn {
  /** False in a browser without the JSON forms. The pages then offer no passkey button. */
  supported(): boolean {
    return (
      typeof PublicKeyCredential !== 'undefined' &&
      'parseCreationOptionsFromJSON' in PublicKeyCredential &&
      'parseRequestOptionsFromJSON' in PublicKeyCredential
    );
  }

  /** Makes a passkey. Rejects when the user cancels. */
  async create(options: unknown): Promise<unknown> {
    const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(
      options as PublicKeyCredentialCreationOptionsJSON,
    );
    return ((await navigator.credentials.create({ publicKey })) as PublicKeyCredential).toJSON();
  }

  /** Signs with a passkey that the user chooses. Rejects when the user cancels. */
  async get(options: unknown): Promise<unknown> {
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(
      options as PublicKeyCredentialRequestOptionsJSON,
    );
    return ((await navigator.credentials.get({ publicKey })) as PublicKeyCredential).toJSON();
  }
}
