package com.fariha.apppasskey.repository;

import com.fariha.apppasskey.entity.OAuthConnection;
import com.fariha.apppasskey.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface OAuthConnectionRepository extends JpaRepository<OAuthConnection, UUID> {

    Optional<OAuthConnection> findByProviderAndProviderUserId(String provider, String providerUserId);

    List<OAuthConnection> findByUser(User user);

    boolean existsByProviderAndProviderUserId(String provider, String providerUserId);
}
