package com.fariha.apppasskey.repository;

import com.fariha.apppasskey.entity.Passkey;
import com.fariha.apppasskey.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface PasskeyRepository extends JpaRepository<Passkey, UUID> {

    Optional<Passkey> findByCredentialId(String credentialId);

    List<Passkey> findByUser(User user);

    List<Passkey> findByUserEmail(String email);

    boolean existsByCredentialId(String credentialId);

    void deleteByCredentialId(String credentialId);
}
