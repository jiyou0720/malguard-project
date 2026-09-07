package com.malguard.service;

import com.malguard.entity.*;
import com.malguard.repository.*;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;

@Service
@RequiredArgsConstructor
@Slf4j
public class SampleService {

    private final SampleRepository sampleRepository;
    private final UserRepository userRepository;

    @Value("${malguard.upload-dir}")
    private String uploadDir;
//
//    @Value("${malguard.allowed-extensions}")
//    private List<String> allowedExtensions;

    @Value("#{'${malguard.allowed-extensions:exe,dll,bat,ps1,zip}'.split(',')}")
    private List<String> allowedExtensions;
    public Sample uploadSample(MultipartFile file, String userEmail) throws IOException, NoSuchAlgorithmException {
        validateFile(file);

        // 파일 저장
        Path uploadPath = Paths.get(uploadDir);
        Files.createDirectories(uploadPath);

        String storedFilename = UUID.randomUUID() + "_" + file.getOriginalFilename();
        Path filePath = uploadPath.resolve(storedFilename);
        Files.copy(file.getInputStream(), filePath, StandardCopyOption.REPLACE_EXISTING);

        // 해시 계산
        byte[] bytes = Files.readAllBytes(filePath);
        String md5    = computeHash(bytes, "MD5");
        String sha1   = computeHash(bytes, "SHA-1");
        String sha256 = computeHash(bytes, "SHA-256");

        // 동일 파일 이미 존재 시 기존 샘플 반환
        Optional<Sample> existing = sampleRepository.findBySha256(sha256);
        if (existing.isPresent()) {
            log.info("중복 파일 감지: SHA256={}", sha256);
            Files.deleteIfExists(filePath);
            return existing.get();
        }

        User user = userRepository.findByEmail(userEmail)
                .orElseThrow(() -> new IllegalArgumentException("사용자를 찾을 수 없습니다."));

        Sample sample = Sample.builder()
                .filename(storedFilename)
                .originalFilename(file.getOriginalFilename())
                .fileType(getExtension(file.getOriginalFilename()))
                .fileSize(file.getSize())
                .md5(md5)
                .sha1(sha1)
                .sha256(sha256)
                .uploadedBy(user)
                .build();

        return sampleRepository.save(sample);
    }

    private void validateFile(MultipartFile file) {
        if (file.isEmpty()) throw new IllegalArgumentException("파일이 비어있습니다.");

        String ext = getExtension(file.getOriginalFilename()).toLowerCase();
        if (!allowedExtensions.contains(ext)) {
            throw new IllegalArgumentException("지원하지 않는 파일 형식입니다: " + ext);
        }
    }

    private String getExtension(String filename) {
        if (filename == null || !filename.contains(".")) return "";
        return filename.substring(filename.lastIndexOf('.') + 1);
    }

    private String computeHash(byte[] data, String algorithm) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance(algorithm);
        byte[] hash = digest.digest(data);
        StringBuilder sb = new StringBuilder();
        for (byte b : hash) sb.append(String.format("%02x", b));
        return sb.toString();
    }
}
