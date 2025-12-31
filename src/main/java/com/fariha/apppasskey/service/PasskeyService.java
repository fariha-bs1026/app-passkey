package com.fariha.apppasskey.service;

import com.fariha.apppasskey.entity.Passkey;
import com.fariha.apppasskey.entity.User;
import com.fariha.apppasskey.repository.PasskeyRepository;
import com.fariha.apppasskey.repository.UserRepository;
import com.webauthn4j.WebAuthnManager;
import com.webauthn4j.authenticator.Authenticator;
import com.webauthn4j.authenticator.AuthenticatorImpl;
import com.webauthn4j.converter.AttestedCredentialDataConverter;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.data.*;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData;
import com.webauthn4j.data.attestation.statement.AttestationStatement;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import com.webauthn4j.data.client.Origin;
import com.webauthn4j.data.client.challenge.Challenge;
import com.webauthn4j.data.client.challenge.DefaultChallenge;
import com.webauthn4j.server.ServerProperty;
import com.webauthn4j.util.Base64UrlUtil;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@Service
@RequiredArgsConstructor
@Slf4j
public class PasskeyService {

    private final PasskeyRepository passkeyRepository;
    private final UserRepository userRepository;

    @Value("${app.webauthn.rp-id:localhost}")
    private String rpId;

    @Value("${app.webauthn.rp-name:App Passkey Demo}")
    private String rpName;

    @Value("${app.webauthn.origin:http://localhost:3000}")
    private String origin;

    @Value("${app.webauthn.attestation-required:false}")
    private boolean attestationRequired;

    @Value("${app.webauthn.allow-cross-platform:true}")
    private boolean allowCrossPlatform;

    private WebAuthnManager webAuthnManager;
    private ObjectConverter objectConverter;
    private AttestedCredentialDataConverter credentialDataConverter;

    private final Map<String, Challenge> challengeStore = new ConcurrentHashMap<>();

    private static final Set<String> TRUSTED_AAGUIDS = Set.of(
            "f24a8e70-d0d3-f82c-2937-32523cc4de5a",
            "6028b017-b1d4-4c02-b4b3-afcdafc96bb2",
            "9ddd1817-af5a-4672-a2b9-3e3dd95000a9",
            "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4",
            "2fc0579f-8113-47ea-b116-bb5a8db9202a",
            "c5ef55ff-ad9a-4b9f-b580-adebafe026d0",
            "cb69481e-8ff7-4039-93ec-0a2729a154a8",
            "ee882879-721c-4913-9775-3dfcce97072a",
            "fa2b99dc-9e39-4257-8f92-4a30d23c4118",
            "bada5566-a7aa-401f-bd96-45619a55120d",
            "d548826e-79b4-db40-a3d8-11116f7e8349",
            "53414d53-554e-4700-0000-000000000000"
    );

    @PostConstruct
    public void init() {
        this.objectConverter = new ObjectConverter();
        this.webAuthnManager = WebAuthnManager.createNonStrictWebAuthnManager(objectConverter);
        this.credentialDataConverter = new AttestedCredentialDataConverter(objectConverter);
    }

    public Map<String, Object> generateRegistrationOptions(String userEmail) {
        User user = userRepository.findByEmail(userEmail)
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        byte[] challengeBytes = new byte[32];
        new SecureRandom().nextBytes(challengeBytes);
        Challenge challenge = new DefaultChallenge(challengeBytes);

        challengeStore.put(userEmail, challenge);

        byte[] userId = user.getId().toString().getBytes();

        List<Passkey> existingPasskeys = passkeyRepository.findByUser(user);
        List<Map<String, Object>> excludeCredentials = existingPasskeys.stream()
                .map(p -> {
                    Map<String, Object> cred = new HashMap<>();
                    cred.put("type", "public-key");
                    cred.put("id", p.getCredentialId());
                    return cred;
                })
                .toList();

        Map<String, Object> options = new LinkedHashMap<>();
        options.put("challenge", Base64UrlUtil.encodeToString(challengeBytes));

        Map<String, Object> rp = new LinkedHashMap<>();
        rp.put("name", rpName);
        rp.put("id", rpId);
        options.put("rp", rp);

        Map<String, Object> userMap = new LinkedHashMap<>();
        userMap.put("id", Base64UrlUtil.encodeToString(userId));
        userMap.put("name", user.getEmail());
        userMap.put("displayName", user.getUsername());
        options.put("user", userMap);

        List<Map<String, Object>> pubKeyCredParams = new ArrayList<>();
        Map<String, Object> es256 = new LinkedHashMap<>();
        es256.put("type", "public-key");
        es256.put("alg", -7); // ES256
        pubKeyCredParams.add(es256);

        Map<String, Object> rs256 = new LinkedHashMap<>();
        rs256.put("type", "public-key");
        rs256.put("alg", -257); // RS256
        pubKeyCredParams.add(rs256);

        options.put("pubKeyCredParams", pubKeyCredParams);
        options.put("timeout", 60000);
        options.put("excludeCredentials", excludeCredentials);

        Map<String, Object> authenticatorSelection = new LinkedHashMap<>();
        if (!allowCrossPlatform) {
            authenticatorSelection.put("authenticatorAttachment", "platform");
        }
        authenticatorSelection.put("requireResidentKey", true);
        authenticatorSelection.put("residentKey", "required");
        authenticatorSelection.put("userVerification", "discouraged");
        options.put("authenticatorSelection", authenticatorSelection);

        options.put("attestation", attestationRequired ? "direct" : "none");

        return options;
    }

    public Map<String, Object> generateRegistrationOptions(String userEmail, String authenticatorType) {
        Map<String, Object> options = generateRegistrationOptions(userEmail);

        if (authenticatorType != null) {
            @SuppressWarnings("unchecked")
            Map<String, Object> authenticatorSelection =
                    (Map<String, Object>) options.get("authenticatorSelection");

            if ("platform".equalsIgnoreCase(authenticatorType)) {
                authenticatorSelection.put("authenticatorAttachment", "platform");
            } else if ("cross-platform".equalsIgnoreCase(authenticatorType)) {
                authenticatorSelection.put("authenticatorAttachment", "cross-platform");
            }
        }

        return options;
    }

    @Transactional
    public void verifyRegistration(String userEmail, Map<String, Object> credential) {
        User user = userRepository.findByEmail(userEmail)
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        Challenge challenge = challengeStore.remove(userEmail);
        if (challenge == null) {
            throw new RuntimeException("Challenge not found or expired");
        }

        try {
            String credentialId = (String) credential.get("id");
            Map<String, Object> response = (Map<String, Object>) credential.get("response");
            String clientDataJSON = (String) response.get("clientDataJSON");
            String attestationObject = (String) response.get("attestationObject");

            byte[] clientDataBytes = Base64UrlUtil.decode(clientDataJSON);
            byte[] attestationBytes = Base64UrlUtil.decode(attestationObject);

            Origin originObj = new Origin(origin);
            ServerProperty serverProperty = new ServerProperty(originObj, rpId, challenge, null);

            RegistrationRequest registrationRequest = new RegistrationRequest(
                    attestationBytes,
                    clientDataBytes
            );

            RegistrationParameters registrationParameters = new RegistrationParameters(
                    serverProperty,
                    null,
                    false,
                    true
            );

            RegistrationData registrationData = webAuthnManager.parse(registrationRequest);
            webAuthnManager.verify(registrationData, registrationParameters);

            AttestedCredentialData attestedCredentialData = registrationData
                    .getAttestationObject()
                    .getAuthenticatorData()
                    .getAttestedCredentialData();

            byte[] credIdBytes = attestedCredentialData.getCredentialId();
            String credIdBase64 = Base64UrlUtil.encodeToString(credIdBytes);

            byte[] publicKeyBytes = credentialDataConverter.convert(attestedCredentialData);
            String publicKeyBase64 = Base64UrlUtil.encodeToString(publicKeyBytes);

            AAGUID aaguidObj = attestedCredentialData.getAaguid();
            String aaguid = aaguidObj != null ? aaguidObj.toString() : null;

            AttestationStatement attestationStatement = registrationData
                    .getAttestationObject()
                    .getAttestationStatement();
            String attestationType = attestationStatement != null
                    ? attestationStatement.getFormat()
                    : "none";

            boolean isTrustedAuthenticator = true;
            if (attestationRequired && aaguid != null) {
                isTrustedAuthenticator = TRUSTED_AAGUIDS.contains(aaguid);
                if (!isTrustedAuthenticator) {
                    log.warn("Untrusted authenticator AAGUID: {} for user: {}", aaguid, userEmail);
                }
            }

            String transports = null;
            @SuppressWarnings("unchecked")
            List<String> transportList = (List<String>) ((Map<String, Object>) credential.get("response"))
                    .get("transports");
            if (transportList != null && !transportList.isEmpty()) {
                transports = String.join(",", transportList);
            }

            String label;
            if (transports != null && (transports.contains("usb") || transports.contains("nfc"))) {
                label = "Security Key " + (passkeyRepository.findByUser(user).size() + 1);
            } else if (transports != null && transports.contains("internal")) {
                label = "Device Passkey " + (passkeyRepository.findByUser(user).size() + 1);
            } else {
                label = "Passkey " + (passkeyRepository.findByUser(user).size() + 1);
            }

            Passkey passkey = Passkey.builder()
                    .user(user)
                    .credentialId(credIdBase64)
                    .publicKeyCose(publicKeyBase64)
                    .signatureCount(registrationData.getAttestationObject()
                            .getAuthenticatorData().getSignCount())
                    .aaguid(aaguid)
                    .transports(transports)
                    .label(label)
                    .build();

            passkeyRepository.save(passkey);

            if (!user.hasAuthMethod("passkey")) {
                user.addAuthMethod("passkey");
                userRepository.save(user);
            }

            log.info("Passkey registered for user: {} with AAGUID: {}, transports: {}, attestation: {}",
                    userEmail, aaguid, transports, attestationType);

        } catch (Exception e) {
            log.error("Failed to verify registration", e);
            throw new RuntimeException("Failed to verify passkey registration: " + e.getMessage());
        }
    }

    public Map<String, Object> generateAuthenticationOptions(String userEmail) {
        byte[] challengeBytes = new byte[32];
        new SecureRandom().nextBytes(challengeBytes);
        Challenge challenge = new DefaultChallenge(challengeBytes);

        String challengeKey = userEmail != null ? userEmail : "anonymous-" + UUID.randomUUID();
        challengeStore.put(challengeKey, challenge);

        Map<String, Object> options = new LinkedHashMap<>();
        options.put("challenge", Base64UrlUtil.encodeToString(challengeBytes));
        options.put("timeout", 60000);
        options.put("rpId", rpId);
        options.put("userVerification", "discouraged");

        if (userEmail != null) {
            List<Passkey> passkeys = passkeyRepository.findByUserEmail(userEmail);
            List<Map<String, Object>> allowCredentials = passkeys.stream()
                    .map(p -> {
                        Map<String, Object> cred = new LinkedHashMap<>();
                        cred.put("type", "public-key");
                        cred.put("id", p.getCredentialId());
                        return cred;
                    })
                    .toList();
            options.put("allowCredentials", allowCredentials);
        } else {
            options.put("allowCredentials", List.of());
        }

        return options;
    }

    @Transactional
    public User verifyAuthentication(Map<String, Object> credential) {
        try {
            String credentialId = (String) credential.get("id");
            Map<String, Object> response = (Map<String, Object>) credential.get("response");
            String clientDataJSON = (String) response.get("clientDataJSON");
            String authenticatorData = (String) response.get("authenticatorData");
            String signature = (String) response.get("signature");
            String userHandle = (String) response.get("userHandle");

            Passkey passkey = passkeyRepository.findByCredentialId(credentialId)
                    .orElseThrow(() -> new RuntimeException("Passkey not found"));

            User user = passkey.getUser();

            Challenge challenge = challengeStore.remove(user.getEmail());
            if (challenge == null) {
                for (String key : challengeStore.keySet()) {
                    if (key.startsWith("anonymous-")) {
                        challenge = challengeStore.remove(key);
                        break;
                    }
                }
            }

            if (challenge == null) {
                throw new RuntimeException("Challenge not found or expired");
            }

            byte[] clientDataBytes = Base64UrlUtil.decode(clientDataJSON);
            byte[] authenticatorDataBytes = Base64UrlUtil.decode(authenticatorData);
            byte[] signatureBytes = Base64UrlUtil.decode(signature);

            Origin originObj = new Origin(origin);
            ServerProperty serverProperty = new ServerProperty(originObj, rpId, challenge, null);

            byte[] credentialIdBytes = Base64UrlUtil.decode(passkey.getCredentialId());
            byte[] publicKeyBytes = Base64UrlUtil.decode(passkey.getPublicKeyCose());

            AttestedCredentialData attestedCredentialData = credentialDataConverter.convert(publicKeyBytes);

            Authenticator authenticator = new AuthenticatorImpl(
                    attestedCredentialData,
                    null,
                    passkey.getSignatureCount()
            );

            AuthenticationRequest authenticationRequest = new AuthenticationRequest(
                    credentialIdBytes,
                    null,
                    authenticatorDataBytes,
                    clientDataBytes,
                    null,
                    signatureBytes
            );

            AuthenticationParameters authenticationParameters = new AuthenticationParameters(
                    serverProperty,
                    authenticator,
                    null,
                    true
            );

            AuthenticationData authenticationData = webAuthnManager.parse(authenticationRequest);
            webAuthnManager.verify(authenticationData, authenticationParameters);

            passkey.setSignatureCount(authenticationData.getAuthenticatorData().getSignCount());
            passkey.setLastUsedAt(Instant.now());
            passkeyRepository.save(passkey);

            log.info("Passkey authentication successful for user: {}", user.getEmail());
            return user;

        } catch (Exception e) {
            log.error("Failed to verify authentication", e);
            throw new RuntimeException("Failed to verify passkey authentication: " + e.getMessage());
        }
    }

    public List<Passkey> getUserPasskeys(String userEmail) {
        return passkeyRepository.findByUserEmail(userEmail);
    }

    @Transactional
    public void deletePasskey(String userEmail, String credentialId) {
        Passkey passkey = passkeyRepository.findByCredentialId(credentialId)
                .orElseThrow(() -> new RuntimeException("Passkey not found"));

        if (!passkey.getUser().getEmail().equals(userEmail)) {
            throw new RuntimeException("Not authorized to delete this passkey");
        }

        passkeyRepository.delete(passkey);
    }
}
