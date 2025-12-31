package com.fariha.apppasskey.dto.response;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.Set;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class AccountStatusResponse {

    private String email;
    private String username;
    private boolean emailVerified;
    private Set<String> authMethods;
    private boolean hasPassword;
    private boolean hasGoogle;
    private boolean hasPasskey;
    private int passkeyCount;
}
