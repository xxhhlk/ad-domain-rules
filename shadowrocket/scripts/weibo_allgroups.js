/**
 * 微博首页分组 Tab：只清推广 Tab，保留「全部关注」
 *
 * 上游 weibo_ads.js 在 /groups/allgroups/v2 分支里会 delete 首页第一个分组标签
 * （作者注释「删除恶心人的全部微博」），「全部关注」因此消失。本脚本仅保留其
 * removePageDataAds 逻辑：剔除 pageDataType === "homeExtend" 的推广 Tab。
 */

const url = $request.url;

try {
  const data = JSON.parse($response.body);

  if (url.includes("/groups/allgroups/v2") && Array.isArray(data.pageDatas)) {
    for (let i = data.pageDatas.length - 1; i >= 0; i--) {
      if (data.pageDatas[i]?.pageDataType === "homeExtend") {
        data.pageDatas.splice(i, 1);
      }
    }
  }

  $done({ body: JSON.stringify(data) });
} catch (e) {
  console.log(`weibo_allgroups: ${e}`);
  $done({});
}
