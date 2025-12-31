package com.fariha.apppasskey.security.oauth2;

import com.fariha.apppasskey.entity.OAuthConnection;
import com.fariha.apppasskey.entity.User;
import com.fariha.apppasskey.repository.OAuthConnectionRepository;
import com.fariha.apppasskey.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Map;
import java.util.Optional;

@Service
@RequiredArgsConstructor
@Slf4j
public class CustomOAuth2UserService extends DefaultOAuth2UserService {

    private final UserRepository userRepository;
    private final OAuthConnectionRepository oAuthConnectionRepository;

    @Override
    @Transactional
    public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {
        OAuth2User oAuth2User = super.loadUser(userRequest);

        String provider = userRequest.getClientRegistration().getRegistrationId();
        Map<String, Object> attributes = oAuth2User.getAttributes();

        String providerUserId = extractProviderId(provider, attributes);
        String email = extractEmail(provider, attributes);
        String name = extractName(provider, attributes);

        Optional<OAuthConnection> existingConnection =
                oAuthConnectionRepository.findByProviderAndProviderUserId(provider, providerUserId);

        User user;
        if (existingConnection.isPresent()) {
            user = existingConnection.get().getUser();
            log.info("Existing OAuth user logged in: {}", user.getEmail());
        } else {
            Optional<User> existingUser = userRepository.findByEmail(email);
            if (existingUser.isPresent()) {
                user = existingUser.get();
                user.addAuthMethod(provider.toLowerCase());
                userRepository.save(user);
                createOAuthConnection(user, provider, providerUserId);
                log.info("Linked OAuth ({}) to existing user: {}", provider, user.getEmail());
            } else {
                user = createNewUser(email, name, provider);
                createOAuthConnection(user, provider, providerUserId);
                log.info("Created new OAuth user: {}", user.getEmail());
            }
        }

        return new CustomOAuth2User(oAuth2User, user);
    }

    private String extractProviderId(String provider, Map<String, Object> attributes) {
        return switch (provider) {
            case "google" -> (String) attributes.get("sub");
            case "github" -> String.valueOf(attributes.get("id"));
            default -> throw new OAuth2AuthenticationException("Unsupported provider: " + provider);
        };
    }

    private String extractEmail(String provider, Map<String, Object> attributes) {
        return switch (provider) {
            case "google" -> (String) attributes.get("email");
            case "github" -> {
                String email = (String) attributes.get("email");
                yield email != null ? email : attributes.get("login") + "@github.local";
            }
            default -> throw new OAuth2AuthenticationException("Unsupported provider: " + provider);
        };
    }

    private String extractName(String provider, Map<String, Object> attributes) {
        return switch (provider) {
            case "google" -> (String) attributes.get("name");
            case "github" -> {
                String name = (String) attributes.get("name");
                yield name != null ? name : (String) attributes.get("login");
            }
            default -> "User";
        };
    }

    private User createNewUser(String email, String name, String provider) {
        String username = generateUniqueUsername(email);
        User user = User.builder()
                .email(email)
                .username(username)
                .authMethods(provider.toLowerCase())
                .emailVerified(true)
                .enabled(true)
                .build();
        return userRepository.save(user);
    }

    private String generateUniqueUsername(String email) {
        String baseUsername = email.split("@")[0];
        String username = baseUsername;
        int counter = 1;

        while (userRepository.existsByUsername(username)) {
            username = baseUsername + counter++;
        }
        return username;
    }

    private void createOAuthConnection(User user, String provider, String providerUserId) {
        OAuthConnection connection = OAuthConnection.builder()
                .user(user)
                .provider(provider)
                .providerUserId(providerUserId)
                .build();
        oAuthConnectionRepository.save(connection);
    }
}
