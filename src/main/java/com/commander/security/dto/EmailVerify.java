package com.commander.security.dto;

import lombok.Data;

@Data
public class EmailVerify {
    private String email;
    private String verificationCode;
}
