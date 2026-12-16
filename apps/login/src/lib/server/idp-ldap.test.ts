import { Code, ConnectError } from "@connectrpc/connect";
import { beforeEach, describe, expect, test, vi } from "vitest";
import { createNewSessionForLDAP } from "./idp";

vi.mock("next/headers", () => ({
  headers: vi.fn().mockResolvedValue({}),
}));

vi.mock("next/navigation", () => ({
  redirect: vi.fn(),
}));

vi.mock("@/lib/cookies", () => ({
  getSessionCookieById: vi.fn(),
}));

vi.mock("../service-url", () => ({
  getServiceConfig: vi.fn().mockReturnValue({ serviceConfig: { baseUrl: "https://api.example.com" } }),
}));

vi.mock("./host", () => ({
  getInstanceHost: vi.fn(),
  getPublicHost: vi.fn(),
}));

vi.mock("../zitadel", () => ({
  startLDAPIdentityProviderFlow: vi.fn(),
}));

vi.mock("../fingerprint", () => ({
  getFingerprintIdCookie: vi.fn(),
  getOrSetFingerprintId: vi.fn(),
}));

describe("createNewSessionForLDAP", () => {
  let mockStartLDAP: any;

  const command = { username: "user@farinter.net", password: "secret", idpId: "idp1", link: false };

  beforeEach(async () => {
    vi.clearAllMocks();
    const { startLDAPIdentityProviderFlow } = await import("../zitadel");
    mockStartLDAP = vi.mocked(startLDAPIdentityProviderFlow);
  });

  test("returns an error result (no throw) when Zitadel rejects the LDAP credentials", async () => {
    mockStartLDAP.mockRejectedValue(new ConnectError("Login at External IDP failed (COMMAND-nzun2i)", Code.InvalidArgument));

    await expect(createNewSessionForLDAP(command)).resolves.toEqual({ error: "Invalid username or password" });
  });

  test("tells the user that the domain password is expired", async () => {
    mockStartLDAP.mockRejectedValue(
      new ConnectError("Login at External IDP failed (COMMAND-LdapPwExp)", Code.InvalidArgument),
    );

    await expect(createNewSessionForLDAP(command)).resolves.toEqual({
      error: "Tu contraseña de dominio está vencida. Cambiala en tu equipo o pedile a Soporte que te la restablezca.",
    });
  });

  test("tells the user that the domain account is locked", async () => {
    mockStartLDAP.mockRejectedValue(
      new ConnectError("Login at External IDP failed (COMMAND-LdapLock)", Code.InvalidArgument),
    );

    await expect(createNewSessionForLDAP(command)).resolves.toEqual({
      error: "Tu usuario de dominio está bloqueado. Contactá a Soporte.",
    });
  });

  test("returns an error result when Zitadel answers unauthenticated", async () => {
    mockStartLDAP.mockRejectedValue(new ConnectError("unauthenticated", Code.Unauthenticated));

    await expect(createNewSessionForLDAP(command)).resolves.toEqual({ error: "Invalid username or password" });
  });

  test("still throws on infrastructure errors so they remain visible as 5xx", async () => {
    mockStartLDAP.mockRejectedValue(new ConnectError("backend down", Code.Unavailable));

    await expect(createNewSessionForLDAP(command)).rejects.toThrow("backend down");
  });

  test("redirects to the process page when the flow starts", async () => {
    mockStartLDAP.mockResolvedValue({
      nextStep: { case: "idpIntent", value: { userId: "u1", idpIntentId: "i1", idpIntentToken: "t1" } },
    });

    const result: any = await createNewSessionForLDAP(command);

    expect(result.redirect).toContain("/idp/ldap/process?");
    expect(result.redirect).toContain("userId=u1");
  });
});
