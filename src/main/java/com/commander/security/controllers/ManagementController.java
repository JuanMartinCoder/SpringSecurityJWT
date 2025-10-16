package com.commander.security.controllers;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;


@RestController
@RequestMapping("/api/v1/management")
public class ManagementController {


    @GetMapping
    public ResponseEntity<String> manage(){
        System.out.println("xd");
        return ResponseEntity.ok("ADMIN ROUTE");
    }
}
