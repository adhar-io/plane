/**
 * Copyright (c) 2023-present Plane Software, Inc. and contributors
 * SPDX-License-Identifier: AGPL-3.0-only
 * See the LICENSE file for details.
 */

import { useEffect, useMemo, useState } from "react";
import { observer } from "mobx-react";
import { useSearchParams } from "next/navigation";
import { HideOutline, ShowOutline } from "@makeplane/propel/icons";
// plane internal packages
import type { EAdminAuthErrorCodes, TAdminAuthErrorInfo } from "@plane/constants";
import { API_BASE_URL } from "@plane/constants";
import { Button } from "@makeplane/propel/components/button";
import { InputField } from "@makeplane/propel/components/input-field";
import { Icon } from "@makeplane/propel/components/icon";
import { IconButton } from "@makeplane/propel/components/icon-button";
// assets
import keycloakLogo from "@/app/assets/logos/keycloak-logo.svg?url";
// local components
import { FormHeader } from "@/components/instance/form-header";
// hooks
import { useInstance } from "@/hooks/store";
import { useCsrfToken } from "@/hooks/use-csrf-token";
import { AuthBanner } from "./auth-banner";
import { AuthHeader } from "./auth-header";
import { authErrorHandler } from "./auth-helpers";

// form data
type TFormData = {
  email: string;
  password: string;
};

const defaultFromData: TFormData = {
  email: "",
  password: "",
};

// Adhar fork: god-mode sign-in through Keycloak. Only an EXISTING instance admin
// gets in this way (the API maps the verified email to their account and checks
// InstanceAdmin); it never creates one.
const KEYCLOAK_ADMIN_SIGN_IN_URL = `${API_BASE_URL}/api/instances/admins/keycloak/`;

export const InstanceSignInForm = observer(function InstanceSignInForm() {
  // search params
  const searchParams = useSearchParams();
  const emailParam = searchParams.get("email") || undefined;
  const errorCode = searchParams.get("error_code") || undefined;
  // `?local=1` asks for the email/password form even when Keycloak is on.
  const wantsPassword = searchParams.get("local") === "1";
  const { config } = useInstance();
  const isKeycloakEnabled = Boolean(config?.is_keycloak_enabled);
  // When Keycloak is how this instance signs people in (the workspace password
  // form is off), start it instead of drawing one button to click — but never
  // after an error, so a refused sign-in shows why instead of looping.
  const startsKeycloak = isKeycloakEnabled && !config?.is_email_password_enabled && !errorCode && !wantsPassword;
  const showsPasswordForm = !isKeycloakEnabled || wantsPassword;
  // state
  const [showPassword, setShowPassword] = useState(false);
  const csrfToken = useCsrfToken();
  const [formData, setFormData] = useState<TFormData>(defaultFromData);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [errorInfo, setErrorInfo] = useState<TAdminAuthErrorInfo | undefined>(undefined);

  const handleFormChange = (key: keyof TFormData, value: string | boolean) =>
    setFormData((prev) => ({ ...prev, [key]: value }));

  useEffect(() => {
    if (emailParam) setFormData((prev) => ({ ...prev, email: emailParam }));
  }, [emailParam]);

  const isButtonDisabled = useMemo(
    () => isSubmitting || !csrfToken || !formData.email || !formData.password,
    [csrfToken, formData.email, formData.password, isSubmitting]
  );

  useEffect(() => {
    if (startsKeycloak) window.location.assign(KEYCLOAK_ADMIN_SIGN_IN_URL);
  }, [startsKeycloak]);

  useEffect(() => {
    if (errorCode) {
      const errorDetail = authErrorHandler(errorCode?.toString() as EAdminAuthErrorCodes);
      if (errorDetail) {
        setErrorInfo(errorDetail);
      }
    }
  }, [errorCode]);

  return (
    <>
      <AuthHeader />
      <div className="mt-10 flex w-full flex-grow flex-col items-center justify-center py-6">
        <div className="relative flex w-full max-w-[22.5rem] flex-col gap-6">
          <FormHeader
            heading="Manage your Plane instance"
            subHeading="Configure instance-wide settings to secure your instance"
          />
          {isKeycloakEnabled && (
            <div className="space-y-4">
              {/* only fixed messages keyed by error_code: never render error_message from the URL */}
              {errorInfo && !showsPasswordForm && <AuthBanner bannerData={errorInfo} handleBannerData={setErrorInfo} />}
              <Button
                variant={showsPasswordForm ? "secondary" : "primary"}
                size="lg"
                stretch="full"
                nativeButton={false}
                render={<a href={KEYCLOAK_ADMIN_SIGN_IN_URL} aria-label="Continue with Keycloak" />}
                icon={<img src={keycloakLogo} height={18} width={18} alt="" />}
                loading={startsKeycloak}
                label="Continue with Keycloak"
              />
              {!showsPasswordForm && (
                <p className="text-center text-13 text-tertiary">
                  Instance admins sign in with their Keycloak account.{" "}
                  <a className="underline underline-offset-4" href="?local=1">
                    Use an email and password instead
                  </a>
                </p>
              )}
            </div>
          )}
          {showsPasswordForm && (
            <form
              className="space-y-4"
              method="POST"
              action={`${API_BASE_URL}/api/instances/admins/sign-in/`}
              onSubmit={() => setIsSubmitting(true)}
              onError={() => setIsSubmitting(false)}
            >
              {/* only fixed messages keyed by error_code: never render error_message from the URL */}
              {errorInfo && <AuthBanner bannerData={errorInfo} handleBannerData={setErrorInfo} />}
              <input type="hidden" name="csrfmiddlewaretoken" value={csrfToken} />

              <InputField
                size="lg"
                id="email"
                name="email"
                type="email"
                placeholder="name@company.com"
                value={formData.email}
                onChange={(e) => handleFormChange("email", e.target.value)}
                autoComplete="off"
                // oxlint-disable-next-line jsx-a11y/no-autofocus -- sole primary field of a dedicated sign-in page
                autoFocus
                orientation="vertical"
                label="Email"
                required
              />

              <InputField
                size="lg"
                id="password"
                name="password"
                type={showPassword ? "text" : "password"}
                placeholder="Enter your password"
                value={formData.password}
                onChange={(e) => handleFormChange("password", e.target.value)}
                autoComplete="off"
                orientation="vertical"
                label="Password"
                required
                endIcon={
                  <IconButton
                    type="button"
                    variant="ghost"
                    size="sm"
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    aria-pressed={showPassword}
                    icon={<Icon icon={showPassword ? HideOutline : ShowOutline} />}
                    onClick={() => setShowPassword((visible) => !visible)}
                  />
                }
              />
              <div className="py-2">
                <Button
                  type="submit"
                  variant="primary"
                  size="lg"
                  stretch="full"
                  disabled={isButtonDisabled}
                  loading={isSubmitting}
                  label="Sign in"
                />
              </div>
            </form>
          )}
        </div>
      </div>
    </>
  );
});
