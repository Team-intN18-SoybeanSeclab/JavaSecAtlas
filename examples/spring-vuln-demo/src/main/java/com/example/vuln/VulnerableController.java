package com.example.vuln;

import java.io.File;
import java.io.FileInputStream;
import java.net.URL;
import javax.xml.parsers.DocumentBuilderFactory;

import org.apache.shiro.authz.annotation.RequiresPermissions;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api")
public class VulnerableController {
    @GetMapping("/fetch")
    public String fetch(@RequestParam String url) throws Exception {
        return new String(new URL(url).openConnection().getInputStream().readAllBytes());
    }

    @PostMapping("/xml")
    public String parseXml(@RequestParam String xmlPath) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        return factory.newDocumentBuilder().parse(new File(xmlPath)).getDocumentElement().getNodeName();
    }

    @GetMapping("/spel")
    public Object eval(@RequestParam String expr) {
        ExpressionParser parser = new SpelExpressionParser();
        return parser.parseExpression(expr).getValue();
    }

    @RequiresPermissions("file:read")
    @GetMapping("/download")
    public byte[] download(@RequestParam String file) throws Exception {
        File target = new File("/var/app/files", file);
        return new FileInputStream(target).readAllBytes();
    }

    @PostMapping("/upload")
    public String upload(@RequestParam MultipartFile file) throws Exception {
        File target = new File("/var/app/upload", file.getOriginalFilename());
        file.transferTo(target);
        return "ok";
    }
}

