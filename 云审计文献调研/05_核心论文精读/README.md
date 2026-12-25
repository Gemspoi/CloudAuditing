# 18 篇核心论文全文精读

[项目交接与下一步](../../HANDOFF.md) · [原始 88 条题录及对照表](../03_文献对照表.csv)

2026-12-24 完成三组全文阅读。各篇按原文印刷页码或 PDF 序号标注，涵盖研究动机、信任关系、构造、证明所覆盖的事件、实验基线和选题判断。图上估值、文中报告和另行换算分开写。未逐式独立复证，也未复现各篇原型。

| 笔记 | 编号 | 先看什么 |
|---|---|---|
| [审计者与定位](01_审计者与定位.md) | K05、C01、K03、A02、A03、A01、A06 | 分清换授权用户、换雾节点和门限组内换主。追踪谁看过完整任务列表、谁能复核原始响应。 |
| [去重与共享](02_去重与共享.md) | D05、D07、D09、D14、S06、S05 | 分清写时复制、历史版本保留、同文件共管和转移后更新。 |
| [可恢复性与部署](03_可恢复性与部署.md) | P15、P16、P07、M05、M08 | 分清抽样持有、可提取、编码恢复和复制存储。按实际读量、权限和冗余比较。 |

## 现阶段的研究判断

最值得先验证的问题是，若原审计任务有不可重置的期限，数据和审计者在任务完成前都变了，离线用户能否核对整批任务各自的处理结果。三层问题有递进关系，尚不足以认定为三个独立贡献。

| 层次 | 需要单独证明的性质 | 首先要超过的做法 |
|---|---|---|
| 固定版本、固定委托 | 对预先登记的任务，报告能核对每一项的响应与结论，缺席和待补证可区分 | 完整日志回放，单验已报项并批验余项，合约直接验全批。参照 A01、A02、A06。 |
| 允许写入、委托不变 | 旧任务仍按原根和原位置解释，新任务只接受适用的新版本。过期释放证据不影响未结任务 | 每版留根与按根分组复验、写时复制、预先算好并留存响应。参照 C01、D05、D09、K03、S05。 |
| 允许委托方更换审计者 | 离任方停止发新任务，新人接收未结项，原截止时间不变，每项最多一个有效终局。活性另列在线和网络条件 | 等待旧轮结束、取消重发、公开日志由新人重放、稳定验证公钥配成员变更。参照 K05、C01、K03、A03。 |

第一层要先说明谁能证明任务总数、提交时间和收件范围。只见审计者自己挑选的清单，无法判定未出现的条目是否提交过。第二层要分清“旧响应可复验”和“旧文件仍可恢复”。第三层若公开证据已经足够让任意新人重放，或实际合同允许免费重发，就应合并或放弃相应章节。更详细的取舍和待查事项见 [HANDOFF.md](../../HANDOFF.md)。

## 换机时的原文索引

原文不随代码仓库同步。七篇有公开入口，分别为 [K05](https://crad.ict.ac.cn/cn/article/pdf/preview/10.7544/issn1000-1239.20220529.pdf)、[C01](https://files.sciengine.com/pdfs/2096-1146/FE9E75FC08A14801A95D1F8461EF63C7.pdf)、[A06](https://www.jos.org.cn/html/2025/3/7166.htm)、[D14](https://qyzhang.com/papers/zhang2025auditing.pdf)、[S06](https://www.jos.org.cn/html/2025/7/7216.htm)、[P15](https://www.ndss-symposium.org/wp-content/uploads/2023/02/ndss2023_s307_paper.pdf)、[P16](https://www.usenix.org/system/files/sec21-anthoine.pdf)。其余十一篇由用户补入本机 `.build/论文/`。以下只记录对应关系，便于用已有授权副本复核页码。无需全文缓存即可读全部笔记。

| 编号与出版入口 | 本地文件名 |
|---|---|
| [K03](https://doi.org/10.1109/TCC.2026.3759303) | `Leakage-resilient_Cloud_Data_Auditing_with_Efficient_Permission_Transfer_and_Error_Localization_for_Secure_Cloud_Storage_Services.pdf` |
| [A02](https://doi.org/10.1016/j.future.2025.107709) | `1-s2.0-S0167739X25000044-main.pdf` |
| [A03](https://doi.org/10.1016/j.cose.2026.105006) | `1-s2.0-S0167404826001823-main.pdf` |
| [A01](https://doi.org/10.1016/j.future.2019.01.009) | `1-s2.0-S0167739X18319861-main.pdf` |
| [D05](https://doi.org/10.1109/TON.2025.3614191) | `FiDD_Secure_Fine-Grained_Deduplication_and_Dynamic_Auditing_Scheme_for_Cloud_Storage.pdf` |
| [D07](https://doi.org/10.1109/TNSM.2025.3569833) | `Secure_Deduplication_and_Cloud_Storage_Auditing_With_Efficient_Dynamic_Ownership_Management_and_Data_Dynamics.pdf` |
| [D09](https://doi.org/10.1109/TCC.2026.3675378) | `Efficient_and_Secure_Dynamic_Auditing_and_Deduplication_in_Multi-Cloud_Storage.pdf` |
| [S05](https://doi.org/10.1109/TCC.2026.3656359) | `A_Verifiable_Secure_Sharing_and_Dynamic_Auditing_Method_for_Ownership_Transfer_of_Cloud_Data.pdf` |
| [P07](https://doi.org/10.1016/j.jpdc.2024.104870) | `1-s2.0-S0743731524000340-main.pdf` |
| [M05](https://doi.org/10.1016/j.jisa.2025.104262) | `1-s2.0-S2214212625002996-main.pdf` |
| [M08](https://doi.org/10.1109/TIFS.2025.3630070) | `Efficient_and_Verifiable_Proof_of_Replicated_Storage.pdf` |

2026-12-25 已据本目录将上表 11 篇由 B 更新为 A，同步 CSV、HTML 和 RIS 的核读信息。CSV 筛选“优先精读”为“是”仍能得到上述 18 篇。首轮 DOCX 保留历史统计。后续进度见[选题核查](../06_选题核查/README.md)。
