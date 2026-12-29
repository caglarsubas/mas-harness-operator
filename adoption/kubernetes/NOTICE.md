# Notices: the Kubernetes Go modules in the operator

The operator links 52 Go modules. This page names each licence, notice and patent text of these modules by module,
path and sha256. It copies none of them: two texts hold an e-mail address and one holds account handles.

Go's standard library and runtime, Go 1.26.7, are linked as well; their licence texts and known security faults are
not reviewed here.

The first packet that publishes the operator image must carry the texts verbatim, and Go's own licence with them, as a
named condition of that packet. Which packet that is: NOT DECIDED.

The owner accepted the notice of sigs.k8s.io/randfill and the patent text of seven modules on 2026-12-16 and asked that
both travel with the image. LICENCES.json holds the licence of each module and the five cases.

Kubernetes itself is not in the product. The customer supplies the cluster.

## When these records are renewed

A packet that changes go.mod, go.sum or the Go version in tools.lock names adoption/kubernetes/ and tests/adoption/ in
its allowedPaths and renews PROVIDER.json, SBOM.cdx.json, LICENCES.json, NOTICE.md and the counts and digests in
tests/adoption/test_provider_records.py, after a new licence review.

OP-ENGINE-CONNECT-001 names the same two folders when it fills checkedVersions or changes the adapter's state
NOT_BUILT.

## 82 texts

| Module | Version | Path | Kind | sha256 |
|---|---|---|---|---|
| github.com/beorn7/perks | v1.0.1 | LICENSE | LICENCE_TEXT | 0db7c9ebb3717e526f34f87dd1ee8bc77d36846e29cb0cec9246f7138fbe962b |
| github.com/cespare/xxhash/v2 | v2.3.0 | LICENSE.txt | LICENCE_TEXT | f566a9f97bacdaf00d9f21dd991e81dc11201c4e016c86b470799429a1c9a79c |
| github.com/davecgh/go-spew | v1.1.2-0.20180830191138-d8f796af33cc | LICENSE | LICENCE_TEXT | 1b93a317849ee09d3d7e4f1d20c2b78ddb230b4becb12d7c224c927b9d470251 |
| github.com/emicklei/go-restful/v3 | v3.13.0 | LICENSE | LICENCE_TEXT | bf4c2b4f64abc0b760f62c766f0dd5e735a8f1335d5cf2f83db5db65e01399ab |
| github.com/evanphx/json-patch/v5 | v5.9.11 | LICENSE | LICENCE_TEXT | 9cb8ce7ebecf456a156e04c999c32b2eeafb3f7d7e05b9435ac8829d6e0bf734 |
| github.com/fsnotify/fsnotify | v1.9.0 | LICENSE | LICENCE_TEXT | 2dfbe6d2b5eb18b55148f3805d88648a09e0d17e38428123259afb08c8996e37 |
| github.com/fxamacker/cbor/v2 | v2.9.0 | LICENSE | LICENCE_TEXT | 78cad457d5ea7318230f3d969d4cdf29cef45524a1fc8ca3a97646da1ad7a841 |
| github.com/go-logr/logr | v1.4.3 | LICENSE | LICENCE_TEXT | b40930bbcf80744c86c46a12bc9da056641d722716c378f5659b9e555ef833e1 |
| github.com/go-openapi/jsonpointer | v0.21.0 | LICENSE | LICENCE_TEXT | cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 |
| github.com/go-openapi/jsonreference | v0.20.2 | LICENSE | LICENCE_TEXT | cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 |
| github.com/go-openapi/swag | v0.23.0 | LICENSE | LICENCE_TEXT | cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 |
| github.com/google/gnostic-models | v0.7.0 | LICENSE | LICENCE_TEXT | 8c6db340475136df3c1201d458fa5755698eace76e510471ecc9d857d6083dac |
| github.com/google/uuid | v1.6.0 | LICENSE | LICENCE_TEXT | 0a8d61ed3cbfd5312326e8126c31ce9c627a283adc99131b56896d29ada04b2d |
| github.com/josharian/intern | v1.0.0 | license.md | LICENCE_TEXT | ad754e4f7d16f789dd0694828254cb4011928025b0d500339a5c4eded5a0c346 |
| github.com/json-iterator/go | v1.1.12 | LICENSE | LICENCE_TEXT | 3247931083f058b00760a3c32a9ca0962c05e4d562ad2ffcc1753451fa8d4486 |
| github.com/mailru/easyjson | v0.7.7 | LICENSE | LICENCE_TEXT | 87baa92c3100cf37441761262d622db99492ee386a063460d4676143db49af57 |
| github.com/modern-go/concurrent | v0.0.0-20180306012644-bacd9c7ef1dd | LICENSE | LICENCE_TEXT | c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4 |
| github.com/modern-go/reflect2 | v1.0.3-0.20250322232337-35a7c28c31ee | LICENSE | LICENCE_TEXT | c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4 |
| github.com/munnerz/goautoneg | v0.0.0-20191010083416-a7dc8b61c822 | LICENSE | LICENCE_TEXT | aa1376b9bc5dea6f30cdefde40c176a254f247d2814d0a9929395138631b2ae0 |
| github.com/pmezard/go-difflib | v1.0.1-0.20181226105442-5d4384ee4fb2 | LICENSE | LICENCE_TEXT | 2eb550be6801c1ea434feba53bf6d12e7c71c90253e0a9de4a4f46cf88b56477 |
| github.com/prometheus/client_golang | v1.23.2 | LICENSE | LICENCE_TEXT | c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4 |
| github.com/prometheus/client_golang | v1.23.2 | NOTICE | NOTICE | 8548bfb2bc1913396df38c548a6ec60b8dbcac3b0800485a40569c8bdd184471 |
| github.com/prometheus/client_golang | v1.23.2 | internal/github.com/golang/gddo/LICENSE | LICENCE_TEXT | dfffb9ec737eaba985243e95a549bd8c3a4d462032cfe603e2a6704c346427b6 |
| github.com/prometheus/client_model | v0.6.2 | LICENSE | LICENCE_TEXT | c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4 |
| github.com/prometheus/client_model | v0.6.2 | NOTICE | NOTICE | 6c79faa15168885fb88a316ae0df18f486deafddefdc16826cdc56dfbd421e24 |
| github.com/prometheus/common | v0.67.5 | LICENSE | LICENCE_TEXT | c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4 |
| github.com/prometheus/common | v0.67.5 | NOTICE | NOTICE | 600244c8052c8c1d307043fafacbc83b429c171dd8e08f5a537c0a54014585ee |
| github.com/prometheus/procfs | v0.19.2 | LICENSE | LICENCE_TEXT | c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4 |
| github.com/prometheus/procfs | v0.19.2 | NOTICE | NOTICE | 497fcdb9fae55924c12f55f05cbe83a096662e5c591d79b74e4a8f23bab5ffee |
| github.com/spf13/pflag | v1.0.9 | LICENSE | LICENCE_TEXT | b8514c577c1c4b46cee454d5a882b15fa411e72c5bd7f801f241591789fce61a |
| github.com/x448/float16 | v0.8.4 | LICENSE | LICENCE_TEXT | a555f1194fdac34da70fb416968f7e2217b02352c26c1eac2fa45fcb4290ae8d |
| go.yaml.in/yaml/v2 | v2.4.3 | LICENSE | LICENCE_TEXT | b40930bbcf80744c86c46a12bc9da056641d722716c378f5659b9e555ef833e1 |
| go.yaml.in/yaml/v2 | v2.4.3 | LICENSE.libyaml | LICENCE_TEXT | a94710b55e03b5285f77d048c5ba61bb9d6ee04a06c0eb90e68821e11b0c707a |
| go.yaml.in/yaml/v2 | v2.4.3 | NOTICE | NOTICE | f6c2dd3a67b576eafb89b80200b8b1627230bf3821a0c14cb99a22ac19107d00 |
| go.yaml.in/yaml/v3 | v3.0.4 | LICENSE | LICENCE_TEXT | d18f6323b71b0b768bb5e9616e36da390fbd39369a81807cca352de4e4e6aa0b |
| go.yaml.in/yaml/v3 | v3.0.4 | NOTICE | NOTICE | f6c2dd3a67b576eafb89b80200b8b1627230bf3821a0c14cb99a22ac19107d00 |
| golang.org/x/net | v0.49.0 | LICENSE | LICENCE_TEXT | 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad |
| golang.org/x/net | v0.49.0 | PATENTS | PATENT_GRANT | 96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc |
| golang.org/x/oauth2 | v0.34.0 | LICENSE | LICENCE_TEXT | 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad |
| golang.org/x/sync | v0.19.0 | LICENSE | LICENCE_TEXT | 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad |
| golang.org/x/sync | v0.19.0 | PATENTS | PATENT_GRANT | 96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc |
| golang.org/x/sys | v0.40.0 | LICENSE | LICENCE_TEXT | 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad |
| golang.org/x/sys | v0.40.0 | PATENTS | PATENT_GRANT | 96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc |
| golang.org/x/term | v0.39.0 | LICENSE | LICENCE_TEXT | 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad |
| golang.org/x/term | v0.39.0 | PATENTS | PATENT_GRANT | 96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc |
| golang.org/x/text | v0.33.0 | LICENSE | LICENCE_TEXT | 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad |
| golang.org/x/text | v0.33.0 | PATENTS | PATENT_GRANT | 96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc |
| golang.org/x/time | v0.14.0 | LICENSE | LICENCE_TEXT | 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad |
| golang.org/x/time | v0.14.0 | PATENTS | PATENT_GRANT | 96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc |
| gomodules.xyz/jsonpatch/v2 | v2.4.0 | LICENSE | LICENCE_TEXT | c6596eb7be8581c18be736c846fb9173b69eccf6ef94c5135893ec56bd92ba08 |
| google.golang.org/protobuf | v1.36.12-0.20260120151049-f2248ac996af | LICENSE | LICENCE_TEXT | 4835612df0098ca95f8e7d9e3bffcb02358d435dbb38057c844c99d7f725eb20 |
| google.golang.org/protobuf | v1.36.12-0.20260120151049-f2248ac996af | PATENTS | PATENT_GRANT | 96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc |
| gopkg.in/evanphx/json-patch.v4 | v4.13.0 | LICENSE | LICENCE_TEXT | 9cb8ce7ebecf456a156e04c999c32b2eeafb3f7d7e05b9435ac8829d6e0bf734 |
| gopkg.in/inf.v0 | v0.9.1 | LICENSE | LICENCE_TEXT | 050855d9ceedf916a9e9f30d20c6f61a484448d2c2ed5810934bc8aef43861b4 |
| gopkg.in/yaml.v3 | v3.0.1 | LICENSE | LICENCE_TEXT | d18f6323b71b0b768bb5e9616e36da390fbd39369a81807cca352de4e4e6aa0b |
| gopkg.in/yaml.v3 | v3.0.1 | NOTICE | NOTICE | f6c2dd3a67b576eafb89b80200b8b1627230bf3821a0c14cb99a22ac19107d00 |
| k8s.io/api | v0.36.0 | LICENSE | LICENCE_TEXT | cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 |
| k8s.io/apiextensions-apiserver | v0.36.0 | LICENSE | LICENCE_TEXT | cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 |
| k8s.io/apimachinery | v0.36.0 | LICENSE | LICENCE_TEXT | cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 |
| k8s.io/apimachinery | v0.36.0 | third_party/forked/golang/LICENSE | LICENCE_TEXT | 2d36597f7117c38b006835ae7f537487207d8ec407aa9d9980794b2030cbc067 |
| k8s.io/client-go | v0.36.0 | LICENSE | LICENCE_TEXT | cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 |
| k8s.io/client-go | v0.36.0 | third_party/forked/golang/LICENSE | LICENCE_TEXT | 2d36597f7117c38b006835ae7f537487207d8ec407aa9d9980794b2030cbc067 |
| k8s.io/client-go | v0.36.0 | third_party/forked/httpcache/LICENSE | LICENCE_TEXT | 38588bc3264e76b10e9f0c9b0fa0a55786dd0dfc1867846dcf6b811c13cb7e53 |
| k8s.io/klog/v2 | v2.140.0 | LICENSE | LICENCE_TEXT | 73ba74dfaa520b49a401b5d21459a8523a146f3b7518a833eea5efa85130bf68 |
| k8s.io/kube-openapi | v0.0.0-20260317180543-43fb72c5454a | LICENSE | LICENCE_TEXT | cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 |
| k8s.io/kube-openapi | v0.0.0-20260317180543-43fb72c5454a | pkg/internal/third_party/go-json-experiment/json/LICENSE | LICENCE_TEXT | 14a34c4db2d21bf9cf80d028b802cd22fed9bf597a6c2db7ce30ee6ffd04967a |
| k8s.io/kube-openapi | v0.0.0-20260317180543-43fb72c5454a | pkg/internal/third_party/govalidator/LICENSE | LICENCE_TEXT | 012d0f6caf604aedba723982c0d8a28f664ecd957de5131bc22c87a0d36b7115 |
| k8s.io/kube-openapi | v0.0.0-20260317180543-43fb72c5454a | pkg/validation/errors/LICENSE | LICENCE_TEXT | cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 |
| k8s.io/kube-openapi | v0.0.0-20260317180543-43fb72c5454a | pkg/validation/spec/LICENSE | LICENCE_TEXT | cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 |
| k8s.io/kube-openapi | v0.0.0-20260317180543-43fb72c5454a | pkg/validation/strfmt/LICENSE | LICENCE_TEXT | cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 |
| k8s.io/kube-openapi | v0.0.0-20260317180543-43fb72c5454a | pkg/validation/validate/LICENSE | LICENCE_TEXT | cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 |
| k8s.io/utils | v0.0.0-20260210185600-b8788abfbbc2 | LICENSE | LICENCE_TEXT | cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 |
| k8s.io/utils | v0.0.0-20260210185600-b8788abfbbc2 | inotify/LICENSE | LICENCE_TEXT | 2d36597f7117c38b006835ae7f537487207d8ec407aa9d9980794b2030cbc067 |
| k8s.io/utils | v0.0.0-20260210185600-b8788abfbbc2 | internal/third_party/forked/golang/LICENSE | LICENCE_TEXT | dd26a7abddd02e2d0aba97805b31f248ef7835d9e10da289b22e3b8ab78b324d |
| k8s.io/utils | v0.0.0-20260210185600-b8788abfbbc2 | third_party/forked/golang/LICENSE | LICENCE_TEXT | dd26a7abddd02e2d0aba97805b31f248ef7835d9e10da289b22e3b8ab78b324d |
| k8s.io/utils | v0.0.0-20260210185600-b8788abfbbc2 | third_party/forked/golang/btree/LICENSE | LICENCE_TEXT | 58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd |
| sigs.k8s.io/controller-runtime | v0.24.1 | LICENSE | LICENCE_TEXT | b40930bbcf80744c86c46a12bc9da056641d722716c378f5659b9e555ef833e1 |
| sigs.k8s.io/json | v0.0.0-20250730193827-2d320260d730 | LICENSE | LICENCE_TEXT | ef523ecf6292d4b80e02e6003dcbaf386e774efe70e8607ad762b1437d1f383b |
| sigs.k8s.io/randfill | v1.0.0 | LICENSE | LICENCE_TEXT | fafd604c0c068855ab2ec82d6d962d21fb0d08e13085f01ac4a8463053fa1138 |
| sigs.k8s.io/randfill | v1.0.0 | NOTICE | NOTICE | 69b2d8ca988fc62b41cd6217562c7804aed88826c393f40512e22e4aaa5ea38f |
| sigs.k8s.io/structured-merge-diff/v6 | v6.3.2 | LICENSE | LICENCE_TEXT | b40930bbcf80744c86c46a12bc9da056641d722716c378f5659b9e555ef833e1 |
| sigs.k8s.io/yaml | v1.6.0 | LICENSE | LICENCE_TEXT | 5dc79da695aea39a47245008a168e3f7d461b686da8bec299fd55fee0393cbcc |

## 15 source files with a licence header of their own, or named like a licence

| Module | Version | Path | Kind | sha256 |
|---|---|---|---|---|
| github.com/google/gnostic-models | v0.7.0 | third_party/google/api/httpbody.proto | SOURCE_HEADER | a1a866d7416d1f0376fb736ca8d4f84a0fa2d2ae660326290414706a28c449df |
| github.com/google/gnostic-models | v0.7.0 | third_party/google/protobuf/any.proto | SOURCE_HEADER | d7c79a05a5c7fae89f0aff26d112e0b60f082fc7fc424e8910be99c86b656260 |
| github.com/google/gnostic-models | v0.7.0 | third_party/google/protobuf/api.proto | SOURCE_HEADER | 4d050ed6172b20717022f081e26ddaaa9e534c58fc7b4cf1e88bde62ebed3c9b |
| github.com/google/gnostic-models | v0.7.0 | third_party/google/protobuf/compiler/plugin.proto | SOURCE_HEADER | cd2173be546c551d04a9d713821c0e00a82e83f8bc79ad585dc97e555571047f |
| github.com/google/gnostic-models | v0.7.0 | third_party/google/protobuf/descriptor.proto | SOURCE_HEADER | 39ee456754055d52a3c8789dfcea8b2e2ea52db6b5836971853002da5d3605cc |
| github.com/google/gnostic-models | v0.7.0 | third_party/google/protobuf/duration.proto | SOURCE_HEADER | 099047097e8fe73657b49ef67af914a7a686ac6154f9d872882708b5eb3db04c |
| github.com/google/gnostic-models | v0.7.0 | third_party/google/protobuf/empty.proto | SOURCE_HEADER | 23b75ded84bd2ee81f0098850ffaa0d5e1a6d881a9e1a760f730989e90534ec3 |
| github.com/google/gnostic-models | v0.7.0 | third_party/google/protobuf/field_mask.proto | SOURCE_HEADER | ed78e81d3f16618964b65692a02d229da6591bbec6eafc2ee4f052eaccf25b8a |
| github.com/google/gnostic-models | v0.7.0 | third_party/google/protobuf/source_context.proto | SOURCE_HEADER | 28377609fb1df35293d637112cb574879465a987d943cd5e6c8feb8845438793 |
| github.com/google/gnostic-models | v0.7.0 | third_party/google/protobuf/struct.proto | SOURCE_HEADER | 7accb70d741132475ef30ac125dfef95835239c792b83ff453a5e132e235a68d |
| github.com/google/gnostic-models | v0.7.0 | third_party/google/protobuf/timestamp.proto | SOURCE_HEADER | 9489462cbd4eff7c013d10de596be38da1087c7824ea34357669bc21bf5c0800 |
| github.com/google/gnostic-models | v0.7.0 | third_party/google/protobuf/type.proto | SOURCE_HEADER | 18e4e0335dd6a5cd0d52530d818496c954ad95a69b304f1c8103d7b2ca2d509a |
| github.com/google/gnostic-models | v0.7.0 | third_party/google/protobuf/wrappers.proto | SOURCE_HEADER | 020c88776e814647da13c1cd5675031a3ffd35b016e64f721c5e066d375d4f43 |
| k8s.io/kube-openapi | v0.0.0-20260317180543-43fb72c5454a | pkg/validation/spec/license.go | SOURCE_FILE_NAME_MATCH | bd0d24eb9e8f26613377e396ba59d9713630d9a020ac9258b783b751b7a1289b |
| k8s.io/kube-openapi | v0.0.0-20260317180543-43fb72c5454a | pkg/validation/spec/license_test.go | SOURCE_FILE_NAME_MATCH | 99b8cc6bf35926b4cdf033e003e52957baac91c9fd45358d816f6b8b977e1ccb |
